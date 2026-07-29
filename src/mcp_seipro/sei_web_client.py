"""Cliente HTTP para o frontend web do SEI (scraper).

Alternativa de alta performance ao mod-wssei REST para operações de listagem
e navegação. Login via formulário SIP, navegação via páginas pré-assinadas
com `infra_hash` capturado na cadeia de redirects.

Performance medida (sei.antaq.gov.br, abril/2026):
- listar_processos: ~14.5 s (REST) → ~0.6 s (web) → 23× mais rápido
- consultar_processo: ~5.9 s (REST 2 calls) → ~0.9 s (web 2 calls) → 6× mais rápido

Limitações:
- Requer cadeia inicial de login (~3-4 s, uma vez por sessão)
- Layout dos campos depende da configuração de painel do usuário no SEI
- Sem suporte a 2FA ou CAPTCHA (aborta com erro)
- Específico para instâncias SEI com Infra v1.5x+ (login form com hdnToken)
"""

from __future__ import annotations

import json
import logging
import os
import re
import warnings
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode, urljoin

import httpx
from bs4 import BeautifulSoup

logger = logging.getLogger(__name__)


class SEIWebClient:
    """Cliente HTTP assíncrono para o frontend web do SEI.

    Mantém uma sessão SIP autenticada e cacheia o `infra_hash` da inbox URL
    e o action+hidden fields do form principal de procedimento_controlar.

    Uso:
        client = SEIWebClient()
        await client.login()
        layout, rows = await client.listar_processos(detalhada=True)
        await client.close()

    A reutilização da sessão é o que torna esse client rápido — login custa
    ~3 s mas listagens subsequentes custam ~600 ms cada.
    """

    def __init__(self, **kwargs: Any) -> None:
        # Reusa as mesmas env vars do SEIClient REST
        sei_url = kwargs.get("sei_url", os.environ.get("SEI_URL", ""))
        # Deriva a raiz web a partir da URL da REST
        # Ex: https://sei.antaq.gov.br/sei/modulos/wssei/... → https://sei.antaq.gov.br
        if "/sei/" in sei_url:
            self.sei_root = sei_url.split("/sei/", 1)[0]
        else:
            self.sei_root = sei_url.rstrip("/")

        self._usuario = kwargs.get("sei_usuario", os.environ.get("SEI_USUARIO", ""))
        self._senha = kwargs.get("sei_senha", os.environ.get("SEI_SENHA", ""))
        # SEI_ORGAO no .env é o id da REST (geralmente "0"). O selOrgao do SIP
        # é descoberto dinamicamente do <select> na página de login.
        self._sigla_orgao = kwargs.get("sei_sigla_orgao", os.environ.get("SEI_SIGLA_ORGAO", "ANTAQ"))
        self._sigla_sistema = kwargs.get("sei_sigla_sistema", os.environ.get("SEI_SIGLA_SISTEMA", "SEI"))

        verify_ssl = kwargs.get("sei_verify_ssl", os.environ.get("SEI_VERIFY_SSL", "true"))
        if isinstance(verify_ssl, str):
            verify_ssl = verify_ssl.lower() != "false"
        if not verify_ssl:
            warnings.filterwarnings("ignore", message="Unverified HTTPS request")

        # Instalações que trocam o login do SIP por um módulo próprio (ex.: o SEI
        # de Goiás usa modulos/goias/login-sei/MdGoiasLoginSEI.php) apontam a
        # página de login por SEI_LOGIN_URL. Sem a variável, vale o SIP padrão.
        self.login_url = kwargs.get("sei_login_url", os.environ.get("SEI_LOGIN_URL", "")) or (
            f"{self.sei_root}/sip/login.php"
            f"?sigla_orgao_sistema={self._sigla_orgao}&sigla_sistema={self._sigla_sistema}"
        )

        _headers = {
            "User-Agent": kwargs.get(
                "sei_user_agent",
                os.environ.get(
                    "SEI_USER_AGENT",
                    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/124.0.0.0 Safari/537.36",
                ),
            ),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "pt-BR,pt;q=0.9,en;q=0.8",
        }
        # Header secreto para regra de bypass do WAF (Cloudflare). Mesmo
        # mecanismo do SEIClient REST — ver SEI_EXTRA_HEADERS.
        extra = os.environ.get("SEI_EXTRA_HEADERS", "").strip()
        if extra:
            if extra.startswith("{"):
                try:
                    _headers.update({str(k): str(v) for k, v in json.loads(extra).items()})
                except (ValueError, AttributeError):
                    pass
            else:
                for pair in extra.split(","):
                    if ":" in pair:
                        k, v = pair.split(":", 1)
                        _headers[k.strip()] = v.strip()

        cookies = None
        cf_clearance = os.environ.get("SEI_CF_CLEARANCE", "").strip()
        if cf_clearance:
            cookies = {"cf_clearance": cf_clearance}

        self._http = httpx.AsyncClient(
            verify=verify_ssl,
            follow_redirects=True,
            timeout=httpx.Timeout(60.0, connect=10.0, read=45.0),
            headers=_headers,
            cookies=cookies,
        )
        self._inbox_url: Optional[httpx.URL] = None
        # cache do form principal de procedimento_controlar (action + hidden fields)
        self._form_action: Optional[str] = None
        self._form_hidden: dict[str, str] = {}
        # cache de URLs de processos individuais (protocolo → href pré-assinado)
        self._trabalhar_links: dict[str, str] = {}
        # cache de URLs de tela (acao → href pré-assinado do menu/inbox)
        self._menu_links: dict[str, str] = {}
        # charset das páginas (o SEI serve iso-8859-1); o POST tem que sair no
        # mesmo encoding, senão termo acentuado não casa nenhum registro
        self._charset = "iso-8859-1"
        # (url, html) da tela de escolha de tipo, reaproveitada entre listar e criar
        self._cache_escolher_tipo: tuple[str, str] = ("", "")

    async def close(self) -> None:
        await self._http.aclose()

    async def _post_form(
        self,
        url: str,
        dados: dict[str, Any],
        referer: Optional[str] = None,
    ) -> httpx.Response:
        """POST de formulário no charset da instância (o httpx assume UTF-8).

        Sem isso, termo com acento vira sequência UTF-8 numa aplicação
        iso-8859-1 e a busca não casa nada — falha silenciosa, devolve zero
        resultados como se não existisse registro.
        """
        corpo = urlencode(dados, doseq=True, encoding=self._charset,
                          errors="xmlcharrefreplace")
        # Origin é obrigatório em parte das telas de escrita: sem ele o SEI
        # processa o POST e devolve o próprio formulário, sem erro e sem
        # gravar. Foi o que travou a abertura de processo — o corpo já estava
        # idêntico ao do browser, faltava só este cabeçalho.
        cabecalhos = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": self.sei_root,
        }
        if referer:
            cabecalhos["Referer"] = referer
        return await self._http.post(url, content=corpo, headers=cabecalhos)

    # ------------------------------------------------------------------
    # Login flow
    # ------------------------------------------------------------------

    async def login(self) -> None:
        """Faz login via formulário SIP e captura a inbox URL com infra_hash."""
        resp = await self._http.get(self.login_url)
        if resp.headers.get("cf-mitigated", "").lower() == "challenge" or (
            "cloudflare" in resp.headers.get("server", "").lower()
            and resp.status_code in (403, 429, 503)
            and "just a moment" in (resp.text or "")[:2000].lower()
        ):
            raise RuntimeError(
                "Login web bloqueado por desafio do Cloudflare (Managed Challenge) "
                "antes de chegar ao SEI. Não é erro de credencial. Solução: regra "
                "de bypass no Cloudflare para /sip/login.php e /sei/, ou configurar "
                f"SEI_EXTRA_HEADERS/SEI_CF_CLEARANCE. (cf-ray={resp.headers.get('cf-ray','?')})"
            )
        if resp.status_code != 200:
            raise RuntimeError(f"GET login.php retornou {resp.status_code}")
        self._charset = resp.charset_encoding or self._charset

        html = resp.text
        if "g-recaptcha" in html or "h-captcha" in html or "hcaptcha" in html:
            raise RuntimeError("CAPTCHA presente no login — abortando.")
        if 'name="txtCodigo2FA"' in html or 'id="txtCodigo2FA"' in html:
            raise RuntimeError("2FA solicitado no login — não suportado.")

        soup = BeautifulSoup(html, "html.parser")
        usuario_input = soup.find("input", attrs={"name": "txtUsuario"})
        if usuario_input is None:
            # Pós-migração SEI 5, a ANTAQ trocou o login web por SSO Microsoft
            # (Entra ID): a página só expõe "Entrar com Microsoft"
            # (acaoLogin(11,'Microsoft') → login_sso.php) e não tem mais campos
            # de usuário/senha. O scraper web depende do form local e não
            # funciona mais. O REST (SEIClient) NÃO é afetado — segue com
            # login/senha via /autenticar.
            if "login_sso.php" in html or "acaoLogin(11" in html or "Microsoft" in html:
                raise RuntimeError(
                    "Login web agora é exclusivamente SSO Microsoft (Entra ID) — "
                    "não há mais formulário de usuário/senha local. O scraper web "
                    "(SEIWebClient) ficou inoperante. Use o SEIClient REST (login/"
                    "senha via /autenticar segue funcionando), em modo "
                    "SEI_TRANSPORT=browser se o Cloudflare estiver ativo."
                )
            raise RuntimeError("Campo txtUsuario não encontrado na página de login.")
        login_form = usuario_input.find_parent("form")
        if login_form is None:
            raise RuntimeError("<form> do login não encontrado.")

        sel_orgao = self._descobrir_sel_orgao(login_form, soup)

        form: dict[str, str] = {
            "txtUsuario": self._usuario,
            "pwdSenha": self._senha,
            "selOrgao": sel_orgao,
        }
        # Crítico: o backend só processa o login se receber o par name=value do
        # botão submit. Sem isso, o PHP renderiza apenas a página de login
        # novamente sem mensagem de erro. O nome varia entre versões do SEI
        # (sbmLogin no SIP antigo, sbmAcessar no SEI 4/5), então lê do form.
        form.update(self._descobrir_submit(login_form, padrao="sbmLogin"))
        for h in login_form.find_all("input", type="hidden"):
            name = h.get("name")
            if name and h.get("value") is not None:
                form[name] = h["value"]
        # O onsubmit ("return acaoLogin(2)") sobrescreve hdnAcao antes do POST:
        # o HTML estático traz 1, que não é a ação de acessar.
        acao = re.search(r"acaoLogin\((\d+)", login_form.get("onsubmit") or "")
        if acao and "hdnAcao" in form:
            form["hdnAcao"] = acao.group(1)
        sel_ctx = login_form.find("select", attrs={"name": "selContexto"})
        if sel_ctx is not None:
            ctx_val = ""
            for opt in sel_ctx.find_all("option"):
                if opt.get("selected") is not None:
                    ctx_val = opt.get("value") or ""
                    break
            form["selContexto"] = ctx_val

        action = login_form.get("action") or self.login_url
        post_url = urljoin(self.login_url, action)
        post_resp = await self._http.post(
            post_url,
            data=form,
            headers={"Referer": self.login_url, "Origin": self.sei_root},
        )
        if post_resp.status_code != 200:
            raise RuntimeError(f"POST login retornou {post_resp.status_code}")

        # após follow_redirects, resp.url é a URL final da cadeia
        # sip/login → sei/inicializar.php → sei/controlador.php?acao=procedimento_controlar
        final_url = post_resp.url
        qs = dict(parse_qsl(
            final_url.query.decode() if isinstance(final_url.query, bytes) else final_url.query
        ))
        if qs.get("acao") != "procedimento_controlar" or "infra_hash" not in qs:
            body = post_resp.text
            if 'name="txtUsuario"' in body or 'id="txtUsuario"' in body:
                raise RuntimeError(
                    "Login falhou: o servidor retornou a página de login novamente. "
                    "Verifique credenciais."
                )
            raise RuntimeError(f"URL inesperada após login: {final_url}")

        self._inbox_url = final_url
        # Sessão nova invalida todo infra_hash: os caches guardam links
        # assinados da sessão anterior e os populate usam setdefault, então sem
        # limpar aqui o relogin reaproveitaria link morto.
        self._trabalhar_links.clear()
        self._menu_links.clear()
        self._form_action = None
        self._form_hidden = {}
        # popula cache do form principal e dos links de processos a partir
        # da própria resposta do post-login (já contém o HTML da inbox)
        self._extract_main_form(post_resp.text)
        self._populate_trabalhar_links(post_resp.text)
        self._populate_menu_links(post_resp.text)
        logger.info("SEI web login bem-sucedido — inbox capturada")

    @staticmethod
    def _descobrir_submit(form, padrao: Optional[str] = None) -> dict[str, str]:
        """Par name=value do botão de submit de um form.

        SIP antigo usa <input name="sbmLogin" value="Acessar">; o SEI 4/5 usa
        <button name="sbmAcessar"> com o rótulo no corpo da tag.

        Devolve vazio quando não há botão nomeado — que é o caso das telas
        submetidas por JavaScript (o botão é `type=button` e chama
        `form.submit()`). Nessas, o browser não envia botão nenhum, e mandar um
        nome inventado faz o backend ignorar o POST em silêncio. `padrao` só
        existe para o login, onde a ausência do par derruba a autenticação.
        """
        for tag in form.find_all(["button", "input"]):
            if (tag.get("type") or "").lower() != "submit":
                continue
            name = tag.get("name")
            if not name:
                continue
            valor = tag.get("value") or tag.get_text(strip=True) or "Acessar"
            return {name: valor}
        return {padrao: "Acessar"} if padrao else {}

    def _descobrir_sel_orgao(self, login_form, soup) -> str:
        """Descobre o value do <select selOrgao> que corresponde ao órgão.

        Estratégia: option já selecionado → option com texto contendo a sigla
        do órgão → primeiro option não-vazio.
        """
        sel = login_form.find("select", attrs={"name": "selOrgao"})
        if sel is None:
            sel = soup.find("select", attrs={"name": "selOrgao"})
        if sel is None:
            raise RuntimeError("<select name='selOrgao'> não encontrado")

        # 1) option já selecionado
        for opt in sel.find_all("option"):
            if opt.get("selected") is not None and opt.get("value") and opt.get("value") != "null":
                return opt["value"]
        # 2) option cujo texto contém a sigla do órgão (ex: ANTAQ)
        sigla_upper = self._sigla_orgao.upper()
        for opt in sel.find_all("option"):
            if sigla_upper in opt.get_text(strip=True).upper() and opt.get("value") and opt.get("value") != "null":
                return opt["value"]
        # 3) primeiro option válido
        for opt in sel.find_all("option"):
            v = opt.get("value")
            if v and v != "null":
                return v
        raise RuntimeError("Nenhum <option> válido em selOrgao.")

    def _extract_main_form(self, html: str) -> None:
        """Captura action + hidden fields do form principal de procedimento_controlar.

        Esse form tem seu próprio `infra_hash` (diferente da inbox URL) e é
        usado para alternar visualização (resumida↔detalhada) e paginação.
        """
        soup = BeautifulSoup(html, "html.parser")
        for f in soup.find_all("form"):
            action = f.get("action") or ""
            if "procedimento_controlar" in action:
                self._form_action = action.replace("&amp;", "&")
                self._form_hidden = {}
                for h in f.find_all("input", type="hidden"):
                    name = h.get("name")
                    if name:
                        self._form_hidden[name] = h.get("value", "") or ""
                return

    def _populate_trabalhar_links(self, inbox_html: str) -> None:
        """Mapeia protocolo → URL pré-assinada de procedimento_trabalhar.

        Sem isso não conseguimos navegar para um processo específico —
        a infra_hash é gerada server-side e não pode ser reconstruída.
        """
        soup = BeautifulSoup(inbox_html, "html.parser")
        for a in soup.find_all("a", href=re.compile(r"acao=procedimento_trabalhar")):
            txt = a.get_text(strip=True)
            href = a.get("href", "").replace("&amp;", "&")
            if txt and href:
                self._trabalhar_links.setdefault(txt, href)

    def _populate_menu_links(self, html: str) -> None:
        """Mapeia `acao` → URL pré-assinada das telas do menu.

        Mesma restrição do `_trabalhar_links`: o `infra_hash` é assinado por
        ação, então reaproveitar o hash de uma tela em outra derruba a sessão
        para o login. Só serve link que o próprio SEI renderizou.
        """
        soup = BeautifulSoup(html, "html.parser")
        for a in soup.find_all("a", href=re.compile(r"acao=[a-z0-9_]+")):
            href = (a.get("href") or "").replace("&amp;", "&")
            m = re.search(r"acao=([a-z0-9_]+)", href)
            if m and "infra_hash=" in href:
                self._menu_links.setdefault(m.group(1), href)

    # ------------------------------------------------------------------
    # Navegação genérica de telas (listagens do menu)
    # ------------------------------------------------------------------

    async def abrir_tela(self, acao: str) -> str:
        """Abre uma tela do menu pela `acao` e devolve o HTML.

        Segue o link pré-assinado que a inbox renderiza. Se a ação ainda não
        está no cache, busca a inbox uma vez para popular. Re-loga e repete
        quando a sessão expira no meio do caminho.
        """
        if self._inbox_url is None:
            await self.login()
        if acao not in self._menu_links:
            await self.fetch_inbox(detalhada=False)
        href = self._menu_links.get(acao)
        if href is None:
            raise RuntimeError(
                f"Ação '{acao}' não está disponível no menu desta unidade/perfil. "
                f"Disponíveis: {', '.join(sorted(self._menu_links))}"
            )

        url = urljoin(str(self._inbox_url), href)
        resp = await self._http.get(url, headers={"Referer": str(self._inbox_url)})
        if resp.status_code != 200:
            raise RuntimeError(f"{acao}: HTTP {resp.status_code}")
        if 'name="txtUsuario"' in resp.text:
            logger.info("Sessão SEI expirou em %s, re-logando", acao)
            self._menu_links.clear()
            self._form_action = None
            self._form_hidden = {}
            await self.login()
            await self.fetch_inbox(detalhada=False)
            href = self._menu_links.get(acao)
            if href is None:
                raise RuntimeError(f"Ação '{acao}' sumiu do menu após re-login.")
            resp = await self._http.get(
                urljoin(str(self._inbox_url), href),
                headers={"Referer": str(self._inbox_url)},
            )
            if resp.status_code != 200:
                raise RuntimeError(f"{acao}: HTTP {resp.status_code} após re-login")
        # Toda tela de listagem (acompanhamento, prazos, sobrestados, lixeira)
        # linka os processos com hash válido. Colher daqui é o que permite
        # abrir processo que não está na caixa da unidade.
        self._populate_trabalhar_links(resp.text)
        return resp.text

    async def _resolver_unidade(self, termo: str) -> tuple[str, str]:
        """Sigla informada → (sigla completa, id) via tela de unidades.

        Os campos de unidade do SEI são autocomplete: o filtro server-side olha
        o hidden com o id e ignora o texto. Sem resolver, a busca sai sem
        recorte nenhum e devolve resultado de todo mundo.
        """
        dados = await self.listar_tela(
            "unidade_listar", filtros={"txtSiglaUnidade": termo}
        )
        itens = dados.get("itens") or []
        if not itens:
            raise RuntimeError(f"Nenhuma unidade casa com {termo!r}.")

        alvo = termo.strip().upper()
        exatas = [i for i in itens if (i.get("Sigla") or "").upper() == alvo]
        escolhida = exatas[0] if exatas else itens[0]
        if not exatas and len(itens) > 1:
            siglas = ", ".join(str(i.get("Sigla")) for i in itens[:8])
            raise RuntimeError(
                f"{termo!r} casa {len(itens)} unidades — informe a sigla completa. "
                f"Candidatas: {siglas}"
            )
        return (str(escolhida.get("Sigla") or termo), str(escolhida.get("id_unidade") or ""))

    async def _pesquisa_rapida(self, protocolo: str) -> Optional[httpx.Response]:
        """Resolve um protocolo pela caixa de pesquisa rápida do topo da tela.

        É lookup direto por número, não passa pelo índice de texto — funciona
        para processo aberto há segundos.
        """
        if self._inbox_url is None:
            return None
        _, html = await self.fetch_inbox(detalhada=False)
        soup = BeautifulSoup(html, "html.parser")
        form = soup.find("form", id="frmProtocoloPesquisaRapida") or soup.find(
            "form", action=re.compile("protocolo_pesquisa_rapida"))
        if form is None:
            return None
        dados = self._campos_do_form(form)
        dados["txtPesquisaRapida"] = protocolo
        resp = await self._post_form(
            urljoin(str(self._inbox_url), (form.get("action") or "").replace("&amp;", "&")),
            dados, referer=str(self._inbox_url),
        )
        # aqui o teste de sessão caída tem que ser o campo de senha: a tela de
        # resultado traz "txtUsuario" no próprio formulário de pesquisa e o
        # heurístico solto daria falso positivo
        if resp.status_code == 200 and 'name="pwdSenha"' not in resp.text:
            self._populate_trabalhar_links(resp.text)
            return resp
        return None

    async def _abrir_processo(self, protocolo: str) -> httpx.Response:
        """Abre o frameset `procedimento_trabalhar` de um processo.

        O href vem do cache alimentado pela inbox e carrega `infra_hash` preso
        à sessão. Depois de muita navegação o SEI pode invalidá-lo e devolver a
        tela de login com HTTP 200 — sem tratar, o sintoma que aparece lá na
        frente é um confuso "ifrArvore não encontrado". Aqui isso vira um
        relogin: o login limpa os caches e a inbox regenera os links.
        """
        if self._inbox_url is None:
            await self.login()

        for tentativa in (1, 2):
            if protocolo not in self._trabalhar_links:
                await self.fetch_inbox(detalhada=False)
            if protocolo not in self._trabalhar_links:
                # A pesquisa rápida resolve o número direto, sem passar pelo
                # índice — é o único caminho para processo recém-aberto, que
                # nem entrou no Solr nem aparece na caixa enquanto não tem
                # documento.
                try:
                    resp = await self._pesquisa_rapida(protocolo)
                    if resp is not None and "id_procedimento=" in str(resp.url):
                        return resp
                except Exception as e:
                    logger.info("Pesquisa rápida por %s falhou: %s", protocolo, e)
            if protocolo not in self._trabalhar_links:
                # fora da caixa da unidade: a pesquisa alcança qualquer processo
                # a que o usuário tem acesso e devolve o link já assinado
                try:
                    await self.pesquisar(protocolo=protocolo)
                except Exception as e:  # pesquisa é só o plano B
                    logger.info("Pesquisa por %s falhou: %s", protocolo, e)
                if protocolo not in self._trabalhar_links:
                    raise RuntimeError(
                        f"Protocolo {protocolo!r} não está na caixa da unidade atual "
                        f"nem foi alcançado pela pesquisa — sem acesso ou número errado."
                    )

            url = urljoin(str(self._inbox_url), self._trabalhar_links[protocolo])
            resp = await self._http.get(url, headers={"Referer": str(self._inbox_url)})
            if resp.status_code != 200:
                raise RuntimeError(f"procedimento_trabalhar status={resp.status_code}")
            if "txtUsuario" not in resp.text:
                return resp

            if tentativa == 2:
                raise RuntimeError(
                    "Sessão do SEI caiu e o relogin não recuperou o link do processo."
                )
            logger.info("Link do processo expirou; re-logando e recarregando a inbox")
            await self.login()

        raise AssertionError("inalcançável")

    async def listar_tela(
        self,
        acao: str,
        filtros: Optional[dict[str, str]] = None,
        **extra: Any,
    ) -> dict:
        """Abre uma tela de listagem e devolve as linhas da tabela principal.

        `filtros` reenvia o form da própria tela com os campos preenchidos —
        é o filtro server-side, o único que enxerga além da página corrente
        (a grid do SEI corta em 50 linhas).
        """
        html = await self.abrir_tela(acao)
        if filtros:
            html = await self._reenviar_form(html, acao, filtros)
        colunas, linhas = parse_tabela(html)
        out: dict[str, Any] = {"acao": acao, "colunas": colunas,
                               "total": len(linhas), "itens": linhas}
        if filtros:
            out["filtros"] = filtros
        if not linhas and "Nenhum registro encontrado" in html:
            out["mensagem"] = "Nenhum registro encontrado"
        out.update(extra)
        return out

    async def _reenviar_form(self, html: str, acao: str, campos: dict[str, str]) -> str:
        """Reenvia o form de uma tela com campos sobrescritos e devolve o HTML."""
        soup = BeautifulSoup(html, "html.parser")
        form = None
        for f in soup.find_all("form"):
            if f"acao={acao}" in (f.get("action") or ""):
                form = f
                break
        if form is None:
            raise RuntimeError(f"Form de '{acao}' não encontrado para filtrar.")

        dados = self._campos_do_form(form)
        dados.update(campos)
        dados.update(self._descobrir_submit(form))
        url = urljoin(str(self._inbox_url), (form.get("action") or "").replace("&amp;", "&"))
        resp = await self._post_form(url, dados, referer=str(self._inbox_url))
        if resp.status_code != 200:
            raise RuntimeError(f"{acao} (filtro): HTTP {resp.status_code}")
        self._populate_trabalhar_links(resp.text)
        return resp.text

    @staticmethod
    def _campos_do_form(form) -> dict[str, Any]:
        """Estado atual de um form renderizado, pronto para reenvio.

        Só entra o que o browser enviaria: campo com valor, checkbox/radio
        marcado, option selecionada. Campo repetido (select múltiplo, como o
        `selOrgaoPesquisa[]` com os 69 órgãos) vira lista — que é como o httpx
        serializa chave repetida.
        """
        dados: dict[str, Any] = {}

        def guarda(nome: str, valor: str) -> None:
            if nome in dados:
                atual = dados[nome]
                dados[nome] = (atual if isinstance(atual, list) else [atual]) + [valor]
            else:
                dados[nome] = valor

        for e in form.find_all(["input", "select", "textarea"]):
            nome = e.get("name")
            if not nome:
                continue
            if e.name == "select":
                for opt in e.find_all("option"):
                    if opt.has_attr("selected") and opt.get("value") is not None:
                        guarda(nome, opt["value"])
            elif e.name == "textarea":
                guarda(nome, e.get_text())
            else:
                tipo = (e.get("type") or "text").lower()
                if tipo in ("checkbox", "radio"):
                    if e.has_attr("checked"):
                        guarda(nome, e.get("value", "on"))
                elif tipo not in ("submit", "button", "reset", "image", "file"):
                    guarda(nome, e.get("value", "") or "")
        return dados

    async def pesquisar(
        self,
        q: str = "",
        *,
        alvo: str = "",
        protocolo: str = "",
        unidade: str = "",
        descricao: str = "",
        numero_documento: str = "",
        data_inicio: str = "",
        data_fim: str = "",
        incluir_tramitacao: bool = False,
        inicio: int = 0,
        extras: Optional[dict[str, str]] = None,
    ) -> dict:
        """Pesquisa do SEI (tela `protocolo_pesquisar`), via reenvio do form.

        Reenvia o form `frmPesquisaProtocolo` com os defaults que a própria
        tela trouxe (inclusive os 69 órgãos pré-selecionados) e sobrescreve só
        o que foi pedido. `alvo`: 'P' processos, 'D' documentos (default da
        tela). `unidade` aceita a sigla e é resolvida para o id, porque o campo
        é autocomplete e o SEI filtra pelo hidden, não pelo texto.
        """
        id_unidade = ""
        if unidade:
            unidade, id_unidade = await self._resolver_unidade(unidade)

        html = await self.abrir_tela("protocolo_pesquisar")
        soup = BeautifulSoup(html, "html.parser")
        form = soup.find("form", id="frmPesquisaProtocolo")
        if form is None:
            form = soup.find("form", action=re.compile(r"acao=protocolo_pesquisar"))
        if form is None:
            raise RuntimeError("Form de pesquisa não encontrado na tela.")

        dados = self._campos_do_form(form)
        sobrescreve: dict[str, str] = {
            "q": q,
            "txtProtocoloPesquisa": protocolo,
            "txtUnidade": unidade,
            "hdnIdUnidade": id_unidade,
            "txtDescricaoPesquisa": descricao,
            "txtNumeroDocumentoPesquisa": numero_documento,
            "txtDataInicio": data_inicio,
            "txtDataFim": data_fim,
        }
        # Os dois ramos do "Pesquisar em" têm checkbox próprio e o SEI ignora a
        # busca se receber os do ramo desmarcado — a tela desabilita via JS, e
        # reenviar o form cru manda os dois. Poda o ramo que não foi escolhido.
        if alvo:
            alvo = alvo.upper()
            sobrescreve["rdoPesquisarEm"] = alvo
            if alvo == "P":
                for campo in ("chkSinDocumentosGerados", "chkSinDocumentosRecebidos"):
                    dados.pop(campo, None)
                dados["chkSinConsiderarDocumentos"] = "S"
            elif alvo == "D":
                dados.pop("chkSinConsiderarDocumentos", None)
        sobrescreve = {k: v for k, v in sobrescreve.items() if v}
        sobrescreve.update(extras or {})

        dados.update(sobrescreve)
        if incluir_tramitacao:
            dados["chkSinTramitacao"] = "S"
        if inicio:
            # a tela pagina por offset (o "ver mais" do SEI), não por número
            dados["hdnInicio"] = str(inicio)
        dados.update(self._descobrir_submit(form))

        url = urljoin(str(self._inbox_url), (form.get("action") or "").replace("&amp;", "&"))
        resp = await self._post_form(url, dados, referer=str(self._inbox_url))
        if resp.status_code != 200:
            raise RuntimeError(f"pesquisa: HTTP {resp.status_code}")

        # o resultado linka cada processo com hash válido — é o caminho para
        # abrir processo de qualquer unidade, não só o da caixa
        self._populate_trabalhar_links(resp.text)
        itens = parse_pesquisa(resp.text)
        return {
            "criterios": sobrescreve,
            "inicio": int(dados.get("hdnInicio") or 0),
            "itens_pagina": len(itens),
            "itens": itens,
        }

    # ------------------------------------------------------------------
    # Listar processos (Controle de Processos / inbox)
    # ------------------------------------------------------------------

    async def fetch_inbox(
        self,
        detalhada: bool = True,
        pagina: int = 0,
        apenas_meus: bool = False,
    ) -> tuple[int, str]:
        """Busca o HTML da página de Controle de Processos.

        - `detalhada=True`: força a visualização Detalhada via POST
          `hdnTipoVisualizacao=D`. A primeira chamada precisa de um GET prévio
          para descobrir o form action; chamadas subsequentes reaproveitam o cache.
        - `pagina=N>0`: POST com `hdnInfraPaginaAtual=N` + `hdnInfraHashCriterios`
          (cacheado da resposta anterior).
        - `apenas_meus=True`: POST `hdnMeusProcessos=M` (TA_MINHAS) — retorna
          apenas processos atribuídos ao usuário logado. Sempre passa o valor
          explicitamente (T ou M) para não herdar de chamadas anteriores.

        Retorna `(bytes, html)`.
        """
        if self._inbox_url is None:
            raise RuntimeError("login() não foi chamado antes de fetch_inbox().")

        # Caso simples: GET inicial sem detalhada/filtros/paginação
        if not detalhada and pagina == 0 and not apenas_meus and self._form_action is None:
            resp = await self._http.get(
                self._inbox_url,
                headers={"Referer": str(self._inbox_url)},
            )
            if resp.status_code != 200:
                raise RuntimeError(f"fetch_inbox status={resp.status_code}")
            self._extract_main_form(resp.text)
            self._populate_trabalhar_links(resp.text)
            self._populate_menu_links(resp.text)
            return len(resp.content), resp.text

        # Precisa do form action — fetch inicial se ainda não temos
        if self._form_action is None:
            seed = await self._http.get(
                self._inbox_url,
                headers={"Referer": str(self._inbox_url)},
            )
            if seed.status_code != 200:
                raise RuntimeError(f"seed inbox status={seed.status_code}")
            self._extract_main_form(seed.text)
            if self._form_action is None:
                raise RuntimeError("Form principal de procedimento_controlar não encontrado")

        # POST para alternar visualização / aplicar filtros / navegar páginas
        post_data = dict(self._form_hidden)
        if detalhada:
            post_data["hdnTipoVisualizacao"] = "D"
        # apenas_meus: sempre seta explicitamente (M ou T) para não herdar
        # estado de chamadas anteriores. Valores em AtividadeRN.php:
        # T=TODAS, M=MINHAS, D=DEFINIDAS, E=ESPECIFICAS.
        post_data["hdnMeusProcessos"] = "M" if apenas_meus else "T"
        if pagina > 0:
            post_data["hdnInfraPaginaAtual"] = str(pagina)

        post_url = urljoin(str(self._inbox_url), self._form_action)
        resp = await self._http.post(
            post_url,
            data=post_data,
            headers={"Referer": str(self._inbox_url)},
        )
        if resp.status_code != 200:
            raise RuntimeError(f"fetch_inbox POST status={resp.status_code}")

        # detecta sessão expirada
        body = resp.text
        if 'name="txtUsuario"' in body or 'id="txtUsuario"' in body:
            logger.info("Sessão SEI expirou, re-logando")
            self._form_action = None
            self._form_hidden = {}
            await self.login()
            return await self.fetch_inbox(
                detalhada=detalhada, pagina=pagina, apenas_meus=apenas_meus
            )

        # atualiza cache do form (action e hashCriterios podem mudar entre páginas)
        self._extract_main_form(body)
        self._populate_trabalhar_links(body)
        self._populate_menu_links(body)
        return len(resp.content), body

    # ------------------------------------------------------------------
    # Consultar processo (página de detalhe)
    # ------------------------------------------------------------------

    async def consultar_processo(self, protocolo_formatado: str) -> dict:
        """Busca dados de um processo navegando pela cadeia de páginas web.

        Fluxo:
        1. Garante que o protocolo está no cache `_trabalhar_links` (links
           pré-assinados extraídos da inbox). Se não, faz fetch_inbox uma vez
           para popular.
        2. GET procedimento_trabalhar.php (frameset, ~70 ms) — confirma o
           id_procedimento e captura a URL assinada do iframe da árvore.
        3. GET procedimento_visualizar / arvore_montar.php (~1 s) — extrai o
           array Nos[] do JS e popula a lista de documentos.
        4. Se houver PASTA colapsadas, faz GET com abrir_pastas=1 para expandir
           todos os processos relacionados.

        Retorna:
            {
              "id_procedimento": str,
              "protocolo": str,
              "tipo": str,           # da tooltip do nó raiz
              "documentos": [{id, label, tipo_no, link}, ...],
              "total_documentos": int,
              "relacionados": [str, ...],
            }

        Raises se o protocolo não for encontrado nos links da inbox.
        Para enriquecer com especificacao/assuntos/interessados (que só estão
        na REST), combine com `SEIClient.consultar_processo_completo()`.
        """
        if self._inbox_url is None:
            raise RuntimeError("login() não foi chamado antes de consultar_processo()")

        # Step 1: procedimento_trabalhar.php (frameset, leve)
        r1 = await self._abrir_processo(protocolo_formatado)
        trab_url = str(r1.url)

        soup_fs = BeautifulSoup(r1.text, "html.parser")
        ifr = soup_fs.find("iframe", id="ifrArvore")
        if ifr is None:
            raise RuntimeError("ifrArvore não encontrado no frameset")
        arvore_src = ifr.get("src", "").replace("&amp;", "&")
        arvore_url = urljoin(str(r1.url), arvore_src)

        # extrai id_procedimento da URL do trabalhar
        m_id = re.search(r"id_procedimento=(\d+)", str(r1.url))
        id_proc = m_id.group(1) if m_id else None

        # Step 2: procedimento_visualizar (arvore_montar.php)
        r2 = await self._http.get(arvore_url, headers={"Referer": trab_url})
        if r2.status_code != 200:
            raise RuntimeError(f"procedimento_visualizar status={r2.status_code}")

        nos = parse_arvore_nos(r2.text)
        arvore_html = r2.text

        # Step 3: Se houver PASTA colapsadas, fetch novamente com abrir_pastas=1
        has_collapsed = len(nos) > 1 and any(n.get("tipo_no") == "PASTA" for n in nos[1:])
        if has_collapsed:
            arvore_url_str = str(arvore_url)
            if "abrir_pastas=" not in arvore_url_str:
                sep = "&" if "?" in arvore_url_str else "?"
                arvore_url_expandida = f"{arvore_url_str}{sep}abrir_pastas=1"
            else:
                arvore_url_expandida = re.sub(r"abrir_pastas=0", "abrir_pastas=1", arvore_url_str)

            r3 = await self._http.get(arvore_url_expandida, headers={"Referer": trab_url})
            if r3.status_code == 200:
                nos = parse_arvore_nos(r3.text)
                arvore_html = r3.text
                logger.debug("Pastas expandidas via abrir_pastas=1")

        result: dict[str, Any] = {
            "id_procedimento": id_proc or "",
            "protocolo": protocolo_formatado,
        }
        if nos:
            root = nos[0]
            result["tipo"] = root.get("tooltip", "")
            result["icone"] = root.get("icone", "")
            # documentos = todos os Nos exceto o root e exceto PASTA
            docs = [
                {
                    "id": n["id"],
                    "label": n.get("label", ""),
                    "tipo_no": n.get("tipo_no", ""),
                    "link": n.get("link", ""),
                }
                for n in nos[1:]
                if n.get("tipo_no") not in ("PASTA",)
            ]
            result["documentos"] = docs
            result["total_documentos"] = len(docs)

        # processos relacionados (cards na sidebar do arvore_montar)
        soup_arv = BeautifulSoup(arvore_html, "html.parser")
        rels: list[str] = []
        for div_rel in soup_arv.find_all("div", class_=re.compile(r"cardRelacionado")):
            link_rel = div_rel.find("a")
            if link_rel:
                rels.append(link_rel.get_text(strip=True))
        if rels:
            result["relacionados"] = rels

        return result

    async def listar_documentos(self, protocolo_formatado: str) -> dict:
        """Lista documentos de um processo via web scraper (arvore_montar).

        Chama `consultar_processo()` internamente e parseia os labels dos nós
        para extrair tipo do documento, sigla da unidade e número SEI.

        Retorna:
            {
              "processo": {"protocolo": str, "id_procedimento": str, "tipo": str},
              "total_documentos": int,
              "documentos": [{ordem, id, nome_composto, tipo_documento, sigla_unidade,
                              numero_sei, tipo_no, icone}, ...],
            }

        ~10× mais rápido que a REST /documento/listar (9.7 s → ~1 s).
        """
        proc = await self.consultar_processo(protocolo_formatado)

        docs_raw = proc.get("documentos", [])
        docs = []
        for i, d in enumerate(docs_raw):
            label = d.get("label", "")
            parsed = _parse_doc_label(label)
            docs.append({
                "ordem": i + 1,
                "id": d["id"],
                "nome_composto": label,
                **parsed,
                "tipo_no": d.get("tipo_no", ""),
                "icone": d.get("icone", ""),
            })

        return {
            "processo": {
                "protocolo": protocolo_formatado,
                "id_procedimento": proc.get("id_procedimento", ""),
                "tipo": proc.get("tipo", ""),
            },
            "total_documentos": len(docs),
            "documentos": docs,
        }

    # ------------------------------------------------------------------
    # Inclusão de documento (escrita)
    # ------------------------------------------------------------------

    async def _abrir_arvore(self, protocolo: str) -> tuple[httpx.Response, httpx.Response]:
        """Abre o processo e a árvore, devolvendo as duas respostas."""
        r1 = await self._abrir_processo(protocolo)
        soup = BeautifulSoup(r1.text, "html.parser")
        ifr = soup.find("iframe", id="ifrArvore")
        if ifr is None:
            raise RuntimeError("ifrArvore não encontrado")
        r2 = await self._http.get(
            urljoin(str(r1.url), ifr.get("src", "").replace("&amp;", "&")),
            headers={"Referer": str(r1.url)},
        )
        if r2.status_code != 200:
            raise RuntimeError(f"árvore: HTTP {r2.status_code}")
        return r1, r2

    async def listar_tipos_processo(self) -> list[dict]:
        """Tipos de processo que a unidade pode abrir."""
        html = await self.abrir_tela("procedimento_escolher_tipo")
        soup = BeautifulSoup(html, "html.parser")
        self._cache_tipo_processo = html
        return [
            {"id_tipo": re.search(r"escolher\((\d+)\)", a["onclick"]).group(1),
             "nome": a.get_text(strip=True)}
            for a in soup.find_all("a", onclick=re.compile(r"escolher\(\d+\)"))
            if a.get_text(strip=True)
        ]

    async def listar_hipoteses_legais(self, nivel_acesso: str = "1") -> list[dict]:
        """Hipóteses legais aceitas para o nível de acesso informado.

        A lista muda entre restrito e sigiloso e não vem renderizada na tela:
        o SEI a carrega por AJAX depois que o nível é escolhido.
        """
        html, r_cad = await self._abrir_cadastro_processo()
        m = re.search(
            r"controlador_ajax\.php\?acao_ajax=hipotese_legal_select_nome_base_legal[^'\"]*",
            r_cad.text,
        )
        if not m:
            return []
        resp = await self._http.post(
            urljoin(str(r_cad.url), m.group(0).replace("&amp;", "&")),
            content=f"nome=null&valor=&idSugestao=&staNivelAcesso={nivel_acesso}",
            headers={"Content-Type": "application/x-www-form-urlencoded",
                     "Referer": str(r_cad.url)},
        )
        return [
            {"id": v, "nome": t.strip()}
            for v, t in re.findall(r'<option value="([^"]*)"[^>]*>([^<]*)</option>', resp.text)
            if v and v != "null"
        ]

    async def _abrir_cadastro_processo(self, id_tipo: str = "411"):
        """Navega da escolha de tipo até o formulário de abertura de processo."""
        html = await self.abrir_tela("procedimento_escolher_tipo")
        soup = BeautifulSoup(html, "html.parser")
        form = soup.find("form", id="frmProcedimentoEscolherTipo")
        if form is None:
            raise RuntimeError("Formulário de escolha de tipo de processo não encontrado.")
        dados = self._campos_do_form(form)
        dados["hdnIdTipoProcedimento"] = id_tipo
        resp = await self._post_form(
            urljoin(str(self._inbox_url), (form.get("action") or "").replace("&amp;", "&")),
            dados, referer=str(self._inbox_url),
        )
        if resp.status_code != 200 or "txtUsuario" in resp.text:
            raise RuntimeError("Não consegui abrir o formulário de processo.")
        return html, resp

    async def criar_processo(
        self,
        tipo: str,
        especificacao: str,
        *,
        nivel_acesso: str = "0",
        hipotese_legal: str = "",
        observacoes: str = "",
        interessado: str = "",
        assunto: str = "",
    ) -> dict:
        """Abre processo na unidade atual. Não tramita: fica aberto aqui.

        `nivel_acesso` "1" (restrito) e "2" (sigiloso) exigem `hipotese_legal`
        — o id vem de `listar_hipoteses_legais`.
        """
        tipos = await self.listar_tipos_processo()
        alvo = tipo.strip().lower()
        casam = [t for t in tipos if t["nome"].strip().lower() == alvo] or \
                [t for t in tipos if alvo in t["nome"].strip().lower()]
        if not casam:
            raise RuntimeError(
                f"Tipo de processo {tipo!r} indisponível. Alguns: "
                + ", ".join(t["nome"] for t in tipos[:12])
            )
        if len(casam) > 1:
            raise RuntimeError(
                f"{tipo!r} casa {len(casam)}: " + ", ".join(t["nome"] for t in casam)
            )
        if nivel_acesso != "0" and not hipotese_legal:
            raise RuntimeError(
                "Nível restrito ou sigiloso exige hipótese legal "
                "(veja listar_hipoteses_legais)."
            )

        _, r_cad = await self._abrir_cadastro_processo(casam[0]["id_tipo"])
        soup = BeautifulSoup(r_cad.text, "html.parser")
        form = soup.find("form", id="frmProcedimentoCadastro")
        if form is None:
            raise RuntimeError("Formulário de cadastro de processo não encontrado.")
        campos = self._campos_do_form(form)
        campos.update({
            "selTipoProcedimento": casam[0]["id_tipo"],
            # o campo tem maxlength=100 e o SEI rejeita em silêncio se vier maior
            "txtDescricao": especificacao[:100],
            "txaObservacoes": observacoes,
            "rdoNivelAcesso": nivel_acesso,
            # mesmo mecanismo do documento: o botão é type=button e o JS troca
            # o flag de 1 para 2 antes de submeter
            "hdnFlagProcedimentoCadastro": "2",
            # a tela pré-reserva um número e o deixa neste campo; a UI manda
            # vazio e deixa o SEI atribuir na gravação
            "hdnProtocoloFormatado": "",
            "hdnSinIndividual": "N",
        })
        # Assunto é obrigatório (o JS valida "Informe os Assuntos") e o SEI o
        # preenche no cliente a partir do tipo. O formato é "<id>±<código> -
        # <descrição>".
        if assunto:
            campos["hdnAssuntos"] = assunto
        if not campos.get("hdnAssuntos"):
            raise RuntimeError(
                "Este tipo de processo exige assunto e a tela não trouxe o padrão. "
                "Informe `assunto` no formato '<id>±<código> - <descrição>'."
            )
        if hipotese_legal:
            campos["selHipoteseLegal"] = hipotese_legal
        if interessado:
            campos["txtInteressadoProcedimento"] = interessado

        resp = await self._post_form(
            urljoin(str(r_cad.url), (form.get("action") or "").replace("&amp;", "&")),
            campos, referer=str(r_cad.url),
        )
        if resp.status_code != 200 or "txtUsuario" in resp.text:
            raise RuntimeError("Falha ao abrir o processo.")
        validacao = re.search(r"txaInfraValidacao[^>]*>([^<]+)", resp.text)
        if validacao and validacao.group(1).strip():
            raise RuntimeError(f"SEI recusou: {validacao.group(1).strip()}")

        # ARMADILHA: `hdnProtocoloFormatado` já vem preenchido no formulário —
        # o SEI pré-reserva o número ao abrir a tela. Achar esse campo NÃO
        # prova que o processo foi criado. Se o formulário voltou, não foi.
        if BeautifulSoup(resp.text, "html.parser").find("form", id="frmProcedimentoCadastro"):
            raise RuntimeError(
                "O SEI devolveu o formulário de abertura em vez de criar o processo. "
                "Falta algum campo que a tela preenche por JavaScript; o número que "
                "aparece no formulário é apenas pré-reservado e não foi consumido."
            )

        m_prot = re.search(r"hdnProtocoloFormatado\"[^>]*value=\"([\d./-]+)\"", resp.text) \
            or re.search(r">(\d{15,})<", resp.text)
        m_id = re.search(r"id_procedimento=(\d+)", str(resp.url)) \
            or re.search(r"id_procedimento=(\d+)", resp.text)
        protocolo = m_prot.group(1) if m_prot else ""
        if not protocolo:
            raise RuntimeError("Processo pode não ter sido aberto: protocolo não retornou.")
        self._trabalhar_links.clear()
        return {
            "protocolo": protocolo,
            "id_procedimento": m_id.group(1) if m_id else "",
            "tipo": casam[0]["nome"],
            "especificacao": especificacao,
            "nivel_acesso": nivel_acesso,
            "hipotese_legal": hipotese_legal,
            "aviso": "Processo aberto na unidade e NÃO tramitado.",
        }

    async def listar_tipos_documento(self, protocolo_formatado: str) -> list[dict]:
        """Tipos de documento que a unidade pode gerar neste processo.

        A tela renderiza cada tipo como `onclick="escolher(<id_serie>)"`; o id
        não aparece no href. Os ids variam por instalação, então não dá para
        fixar em constante.
        """
        _, r2 = await self._abrir_arvore(protocolo_formatado)
        m = re.search(r"(controlador\.php\?acao=documento_escolher_tipo[^\"']*)", r2.text)
        if not m:
            raise RuntimeError("Opção de incluir documento indisponível neste processo.")
        url = urljoin(str(r2.url), m.group(1).replace("&amp;", "&"))
        resp = await self._http.get(url, headers={"Referer": str(r2.url)})
        if resp.status_code != 200:
            raise RuntimeError(f"documento_escolher_tipo: HTTP {resp.status_code}")

        soup = BeautifulSoup(resp.text, "html.parser")
        tipos = []
        for a in soup.find_all("a", onclick=re.compile(r"escolher\(\d+\)")):
            id_serie = re.search(r"escolher\((\d+)\)", a["onclick"]).group(1)
            nome = a.get_text(strip=True)
            if nome:
                tipos.append({"id_serie": id_serie, "nome": nome})
        self._cache_escolher_tipo = (url, resp.text)
        return tipos

    async def criar_documento(
        self,
        protocolo_formatado: str,
        tipo: str,
        conteudo_html: str,
        *,
        descricao: str = "",
        nome_arvore: str = "",
        nivel_acesso: str = "0",
        observacoes: str = "",
    ) -> dict:
        """Inclui documento interno no processo e grava o conteúdo. NÃO assina.

        `tipo` é o nome do tipo como aparece na tela ("Despacho", "Relatório"),
        casado sem diferenciar maiúsculas. `nivel_acesso`: "0" público,
        "1" restrito, "2" sigiloso.

        O documento nasce como minuta, editável e excluível. A assinatura é
        ato pessoal do usuário no SEI e não é feita aqui.
        """
        tipos = await self.listar_tipos_documento(protocolo_formatado)
        alvo = tipo.strip().lower()
        casam = [t for t in tipos if t["nome"].strip().lower() == alvo]
        if not casam:
            casam = [t for t in tipos if alvo in t["nome"].strip().lower()]
        if not casam:
            raise RuntimeError(
                f"Tipo {tipo!r} não disponível. Alguns dos tipos: "
                + ", ".join(t["nome"] for t in tipos[:12])
            )
        if len(casam) > 1:
            raise RuntimeError(
                f"{tipo!r} casa {len(casam)} tipos: "
                + ", ".join(t["nome"] for t in casam)
            )
        id_serie = casam[0]["id_serie"]

        url_tipo, html_tipo = self._cache_escolher_tipo
        soup = BeautifulSoup(html_tipo, "html.parser")
        form = soup.find("form", id="frmDocumentoEscolherTipo")
        if form is None:
            raise RuntimeError("Formulário de escolha de tipo não encontrado.")
        dados = self._campos_do_form(form)
        dados["hdnIdSerie"] = id_serie
        post_url = urljoin(url_tipo, (form.get("action") or "").replace("&amp;", "&"))
        r_cad = await self._post_form(post_url, dados, referer=url_tipo)
        if r_cad.status_code != 200 or "txtUsuario" in r_cad.text:
            raise RuntimeError("Não consegui abrir o formulário de cadastro do documento.")

        soup_cad = BeautifulSoup(r_cad.text, "html.parser")
        form_cad = soup_cad.find("form", id="frmDocumentoCadastro")
        if form_cad is None:
            raise RuntimeError("Formulário de cadastro do documento não encontrado.")
        campos = self._campos_do_form(form_cad)
        campos.update({
            "rdoTextoInicial": "N",          # nasce em branco; o conteúdo vai pelo editor
            "txtDescricao": descricao,
            "txtNomeArvore": nome_arvore,
            "txaObservacoes": observacoes,
            "rdoNivelAcesso": nivel_acesso,
            # O botão "Salvar" é type=button e chama submeter(), que troca esse
            # flag de 1 para 2 antes de enviar. É ele que distingue o POST de
            # gravação do POST que só re-renderiza a tela: mandando 1, o SEI
            # devolve o mesmo formulário, sem erro e sem criar nada.
            "hdnFlagDocumentoCadastro": "2",
        })
        url_gerar = urljoin(str(r_cad.url), (form_cad.get("action") or "").replace("&amp;", "&"))
        r_gerado = await self._post_form(url_gerar, campos, referer=str(r_cad.url))
        if r_gerado.status_code != 200 or "txtUsuario" in r_gerado.text:
            raise RuntimeError("Falha ao gerar o documento.")

        validacao = re.search(r'txaInfraValidacao[^>]*>([^<]+)', r_gerado.text)
        if validacao and validacao.group(1).strip():
            raise RuntimeError(f"SEI recusou: {validacao.group(1).strip()}")

        id_documento = self._extrair_id_documento(r_gerado)
        if not id_documento:
            raise RuntimeError(
                "Documento pode não ter sido criado: id_documento não retornou."
            )

        await self._gravar_conteudo(protocolo_formatado, id_documento, conteudo_html)
        return {
            "processo": protocolo_formatado,
            "id_documento": id_documento,
            "tipo": casam[0]["nome"],
            "descricao": descricao,
            "nivel_acesso": nivel_acesso,
            "assinado": False,
            "aviso": "Documento criado como minuta. A assinatura é ato pessoal no SEI.",
        }

    async def ler_documento_direto(self, protocolo: str, id_documento: str) -> str:
        """Conteúdo do documento pela árvore, sem passar pelo índice da pesquisa.

        Documento recém-criado leva alguns minutos para entrar no índice; este
        caminho enxerga na hora.
        """
        _, r_arv = await self._abrir_arvore(protocolo)
        url = self._link_imprimir(r_arv.text, id_documento)
        if url is None:
            raise RuntimeError(f"Documento {id_documento} não está na árvore do processo.")
        resp = await self._http.get(urljoin(str(r_arv.url), url),
                                    headers={"Referer": str(r_arv.url)})
        if resp.status_code != 200:
            raise RuntimeError(f"documento_imprimir_web: HTTP {resp.status_code}")
        from .html_utils import html_to_markdown
        return html_to_markdown(resp.text)

    async def excluir_documento(self, protocolo: str, id_documento: str) -> dict:
        """Exclui documento não assinado da própria unidade.

        O SEI só oferece a exclusão enquanto o documento é minuta; assinado, a
        opção deixa de existir e nem chega aqui. Serve para desfazer inclusão
        equivocada, não para apagar documento oficial.
        """
        _, r_arv = await self._abrir_arvore(protocolo)
        m_tool = re.search(
            r"controlador\.php\?acao=arvore_visualizar[^\"']*id_documento="
            + re.escape(id_documento) + r"[^\"']*",
            r_arv.text,
        )
        if not m_tool:
            raise RuntimeError(f"Documento {id_documento} não está na árvore do processo.")
        r_tool = await self._http.get(
            urljoin(str(r_arv.url), m_tool.group(0).replace("&amp;", "&")),
            headers={"Referer": str(r_arv.url)},
        )
        m_ex = re.search(r"controlador\.php\?acao=documento_excluir[^\"']*", r_tool.text)
        if not m_ex:
            raise RuntimeError(
                f"Documento {id_documento} não pode ser excluído por esta unidade "
                f"(provavelmente já assinado). Use o cancelamento pelo SEI."
            )
        resp = await self._http.get(
            urljoin(str(r_tool.url), m_ex.group(0).replace("&amp;", "&")),
            headers={"Referer": str(r_tool.url)},
        )
        if resp.status_code != 200:
            raise RuntimeError(f"documento_excluir: HTTP {resp.status_code}")
        validacao = re.search(r"txaInfraValidacao[^>]*>([^<]+)", resp.text)
        return {
            "id_documento": id_documento,
            "excluido": True,
            "mensagem": validacao.group(1).strip() if validacao else "",
        }

    @staticmethod
    def _extrair_id_documento(resp: httpx.Response) -> str:
        """id_documento do documento recém-gerado, da URL ou do corpo."""
        m = re.search(r"id_documento=(\d+)", str(resp.url))
        if m:
            return m.group(1)
        m = re.search(r"id_documento=(\d+)", resp.text)
        return m.group(1) if m else ""

    # marcador que o SEI põe na seção de corpo de todo documento novo
    _PLACEHOLDER_CORPO = "Elaborar o Texto"

    async def _abrir_editor(self, protocolo: str, id_documento: str) -> httpx.Response:
        """Abre `editor_montar` do documento, seguindo a barra de ações da árvore."""
        _, r_arv = await self._abrir_arvore(protocolo)
        m_tool = re.search(
            r"controlador\.php\?acao=arvore_visualizar[^\"']*id_documento="
            + re.escape(id_documento) + r"[^\"']*",
            r_arv.text,
        )
        if not m_tool:
            raise RuntimeError(f"Documento {id_documento} não aparece na árvore.")
        r_tool = await self._http.get(
            urljoin(str(r_arv.url), m_tool.group(0).replace("&amp;", "&")),
            headers={"Referer": str(r_arv.url)},
        )
        m_ed = re.search(r"controlador\.php\?acao=editor_montar[^\"']*", r_tool.text)
        if not m_ed:
            raise RuntimeError(
                f"Documento {id_documento} não é editável por esta unidade "
                f"(pode já estar assinado)."
            )
        r_ed = await self._http.get(
            urljoin(str(r_tool.url), m_ed.group(0).replace("&amp;", "&")),
            headers={"Referer": str(r_tool.url)},
        )
        if r_ed.status_code != 200:
            raise RuntimeError(f"editor_montar: HTTP {r_ed.status_code}")
        return r_ed

    @staticmethod
    def _extrair_json(texto: str, chave: str) -> Any:
        """Lê o objeto JSON que vem depois de `"chave":` num script da página."""
        i = texto.find(f'"{chave}":')
        if i < 0:
            raise RuntimeError(f"Chave {chave!r} não encontrada na configuração do editor.")
        i = texto.index("{", i)
        nivel, dentro, escapa = 0, False, False
        for j in range(i, len(texto)):
            ch = texto[j]
            if escapa:
                escapa = False
                continue
            if ch == "\\":
                escapa = True
            elif ch == '"':
                dentro = not dentro
            elif not dentro:
                if ch == "{":
                    nivel += 1
                elif ch == "}":
                    nivel -= 1
                    if nivel == 0:
                        return json.loads(texto[i:j + 1])
        raise RuntimeError(f"JSON de {chave!r} não fecha.")

    async def _gravar_conteudo(
        self,
        protocolo: str,
        id_documento: str,
        conteudo_html: str,
    ) -> None:
        """Substitui o corpo do documento pelo HTML informado.

        O editor do SEI 5 não grava HTML solto: o documento é um conjunto de
        seções (cabeçalho, referência, assunto, número, corpo, fecho, rodapé) e
        o POST tem que devolver todas. Cabeçalho e rodapé voltam intactos; só a
        seção de corpo é trocada — identificada pelo texto de exemplo que o SEI
        põe em documento recém-criado.
        """
        r_ed = await self._abrir_editor(protocolo, id_documento)

        m_url = re.search(r'"urlSalvar"\s*:\s*"([^"]+)"', r_ed.text)
        if not m_url:
            raise RuntimeError("URL de gravação do editor não encontrada.")
        url_salvar = urljoin(str(r_ed.url), m_url.group(1).replace("&amp;", "&"))
        m_versao = re.search(r'"versao"\s*:\s*(\d+)', r_ed.text)
        versao = int(m_versao.group(1)) if m_versao else 1

        secoes: dict[str, str] = self._extrair_json(r_ed.text, "initialData")
        corpo = next(
            (nome for nome, html in secoes.items() if self._PLACEHOLDER_CORPO in html),
            None,
        )
        if corpo is None:
            raise RuntimeError(
                f"Não identifiquei a seção de corpo do documento {id_documento}: "
                f"ele já foi editado. Grave pelo SEI para não sobrescrever texto."
            )
        secoes[corpo] = conteudo_html

        payload = {
            "secoesConteudo": [{"nome": n, "html": h} for n, h in secoes.items()],
            "ignorarNovaVersao": "N",
            "versao": versao,
            "comentarios": {"itens": [], "hashPosicoes": None},
        }
        resp = await self._http.post(
            url_salvar,
            content=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json", "Referer": str(r_ed.url)},
        )
        if resp.status_code != 200:
            erro = ""
            try:
                erro = json.loads(resp.text).get("erro", "")
            except Exception:
                erro = resp.text[:160]
            raise RuntimeError(f"Gravação do conteúdo falhou: {erro}")

    async def documentos_indexados(self, protocolo_formatado: str) -> list[dict]:
        """Documentos de um processo pelo índice da pesquisa.

        A árvore carrega pasta por AJAX: num processo com muitos documentos o
        SEI agrupa em pastas fechadas e o HTML só traz um nó "Aguarde...".
        A pesquisa por protocolo não tem esse problema — devolve todos, com o
        id de cada um.
        """
        vistos: dict[str, dict] = {}
        for pagina in range(10):
            r = await self.pesquisar(protocolo=protocolo_formatado, inicio=pagina * 10)
            itens = r.get("itens") or []
            for i in itens:
                chave = i.get("id_documento") or i.get("id_anexo") or i.get("titulo", "")
                # o título vem "Oficio Nº <protocolo> - <nome do documento>"
                nome = re.sub(r"^.*?\bN[ºo°]\s*\d+\s*-\s*", "", i.get("titulo", ""))
                vistos.setdefault(str(chave), {
                    "id_documento": i.get("id_documento"),
                    "id_anexo": i.get("id_anexo"),
                    "nome": nome or i.get("titulo"),
                    "unidade": i.get("unidade"),
                    "inclusao": i.get("inclusao"),
                    "link": i.get("link"),
                })
            if len(itens) < 10:
                break
        return list(vistos.values())

    async def ler_documento(
        self,
        protocolo_formatado: str,
        id_documento: str = "",
        nome: str = "",
    ) -> dict:
        """Conteúdo de um documento do processo, em markdown.

        Usa `documento_imprimir_web`, que devolve o documento inteiro numa
        página só — sem os iframes aninhados da tela de visualização. Sem
        `id_documento`, resolve pelo `nome` (substring, ex.: "Ofício Circular
        100") no índice da pesquisa.
        """
        indexados = await self.documentos_indexados(protocolo_formatado)

        if not id_documento:
            if not nome:
                raise RuntimeError(
                    "Informe id_documento ou nome. Documentos: "
                    + "; ".join(d["nome"] for d in indexados)
                )
            alvo = nome.lower()
            casam = [d for d in indexados if alvo in (d["nome"] or "").lower()]
            if not casam:
                raise RuntimeError(
                    f"Nenhum documento casa {nome!r}. Documentos: "
                    + "; ".join(d["nome"] for d in indexados)
                )
            if len(casam) > 1:
                raise RuntimeError(
                    f"{nome!r} casa {len(casam)} documentos: "
                    + "; ".join(d["nome"] for d in casam)
                )
            id_documento = casam[0]["id_documento"] or ""
            if not id_documento:
                raise RuntimeError(f"{casam[0]['nome']!r} é anexo — use baixar_anexo.")

        meta = next((d for d in indexados if d.get("id_documento") == id_documento), {})
        if not meta.get("link"):
            raise RuntimeError(
                f"Documento {id_documento} não está no índice do processo "
                f"{protocolo_formatado}."
            )

        # Abre o processo pelo link do resultado da pesquisa: ele é assinado
        # COM o id_documento, então a árvore que volta já traz o link de
        # impressão desse documento. Não dá para forjar: o infra_hash cobre a
        # query inteira, e trocar o id derruba a sessão para o login.
        r1 = await self._http.get(urljoin(str(self._inbox_url), meta["link"]),
                                  headers={"Referer": str(self._inbox_url)})
        if r1.status_code != 200 or "txtUsuario" in r1.text:
            raise RuntimeError(f"Não consegui abrir o documento {id_documento}.")
        soup = BeautifulSoup(r1.text, "html.parser")
        ifr = soup.find("iframe", id="ifrArvore")
        if ifr is None:
            raise RuntimeError("ifrArvore não encontrado")
        r2 = await self._http.get(
            urljoin(str(r1.url), ifr.get("src", "").replace("&amp;", "&")),
            headers={"Referer": str(r1.url)},
        )

        url_imp = self._link_imprimir(r2.text, id_documento)
        if url_imp is None:
            raise RuntimeError(
                f"Link de impressão do documento {id_documento} não veio na árvore."
            )
        resp = await self._http.get(urljoin(str(r2.url), url_imp),
                                    headers={"Referer": str(r2.url)})
        if resp.status_code != 200:
            raise RuntimeError(f"documento_imprimir_web: HTTP {resp.status_code}")

        from .html_utils import html_to_markdown
        soup_doc = BeautifulSoup(resp.text, "html.parser")
        titulo = soup_doc.find("title")
        return {
            "processo": protocolo_formatado,
            "id_documento": id_documento,
            "nome": meta.get("nome"),
            "titulo": titulo.get_text(strip=True) if titulo else "",
            "unidade": meta.get("unidade"),
            "inclusao": meta.get("inclusao"),
            "conteudo": html_to_markdown(resp.text),
        }

    @staticmethod
    def _nivel_do_no(html_arvore: str, id_documento: str) -> Optional[str]:
        """Nível de acesso do documento, pelo ícone que a árvore usa no nó.

        O SEI troca o ícone do nó (documento_interno_restrito.svg,
        ..._sigiloso.svg) — é o sinal disponível sem a REST. Só serve para
        acionar o gate de conteúdo restrito; a autorização de fato é do SEI,
        que já não entregaria o documento a quem não pode ver.
        """
        for m in re.finditer(r"Nos\[\d+\]\s*=\s*new infraArvoreNo\(([^;]*?)\);",
                             html_arvore, re.S):
            args = m.group(1)
            if f'"{id_documento}"' not in args:
                continue
            baixo = args.lower()
            if "sigiloso" in baixo:
                return "sigiloso"
            if "restrito" in baixo:
                return "restrito"
            return "publico"
        return None

    @staticmethod
    def _link_imprimir(html_arvore: str, id_documento: str) -> Optional[str]:
        """Link `documento_imprimir_web` na árvore, do documento pedido ou qualquer um."""
        for m in re.finditer(
            r"controlador\.php\?acao=documento_imprimir_web[^\"']*", html_arvore
        ):
            url = m.group(0).replace("&amp;", "&")
            if not id_documento or f"id_documento={id_documento}" in url:
                return url
        return None

    async def listar_atividades(
        self,
        protocolo_formatado: str,
        paginas_max: int = 10,
    ) -> dict:
        """Lista andamentos/atividades de um processo via web scraper.

        Scrape de `procedimento_consultar_historico.php` (~370 ms, vs ~2.5 s REST).
        Precisa da URL assinada do histórico que está na árvore do processo.
        A tela pagina de 100 em 100; `paginas_max` limita quantas buscar.

        Retorna:
            {
              "processo": {"protocolo": str, "id_procedimento": str},
              "total_andamentos": int,
              "andamentos": [{data_hora, unidade, usuario, descricao}, ...],
            }
        """
        if self._inbox_url is None:
            raise RuntimeError("login() não foi chamado")

        # frameset → arvore
        r1 = await self._abrir_processo(protocolo_formatado)
        trab_url = str(r1.url)
        soup_fs = BeautifulSoup(r1.text, "html.parser")
        ifr = soup_fs.find("iframe", id="ifrArvore")
        if not ifr:
            raise RuntimeError("ifrArvore não encontrado")
        arvore_url = urljoin(str(r1.url), ifr.get("src", "").replace("&amp;", "&"))

        m_id = re.search(r"id_procedimento=(\d+)", str(r1.url))
        id_proc = m_id.group(1) if m_id else ""

        # fetch arvore para pegar o link do histórico
        r2 = await self._http.get(arvore_url, headers={"Referer": trab_url})
        if r2.status_code != 200:
            raise RuntimeError(f"arvore status={r2.status_code}")

        m_hist = re.search(
            r"(controlador\.php\?acao=procedimento_consultar_historico[^\"']*infra_hash=[a-f0-9]+)",
            r2.text,
        )
        if not m_hist:
            raise RuntimeError("Link procedimento_consultar_historico não encontrado na árvore")
        hist_url = urljoin(str(r2.url), m_hist.group(1).replace("&amp;", "&"))

        # fetch histórico
        r3 = await self._http.get(hist_url, headers={"Referer": str(r2.url)})
        if r3.status_code != 200:
            raise RuntimeError(f"histórico status={r3.status_code}")

        andamentos = _parse_historico(r3.text)
        total = _total_historico(r3.text)

        # A tela corta em 100 por página e só avisa no título
        # ("Lista de Andamentos (184 registros - 1 a 100)"). Processo circular
        # passa fácil disso, e ficar com a primeira página dá uma leitura
        # errada de origem e de quem recebeu.
        pagina = 0
        while total is not None and len(andamentos) < total and pagina < paginas_max - 1:
            pagina += 1
            html = await self._pagina_historico(r3.text, hist_url, pagina)
            novos = _parse_historico(html)
            if not novos:
                break
            andamentos.extend(novos)

        out: dict[str, Any] = {
            "processo": {
                "protocolo": protocolo_formatado,
                "id_procedimento": id_proc,
            },
            "total_andamentos": len(andamentos),
            "andamentos": andamentos,
        }
        if total is not None and len(andamentos) < total:
            out["aviso"] = (
                f"histórico tem {total} registros; devolvendo os {len(andamentos)} "
                f"mais recentes (aumente paginas_max para ver o resto)"
            )
        return out

    async def _pagina_historico(self, html: str, hist_url: str, pagina: int) -> str:
        """Reenvia o form do histórico pedindo outra página."""
        soup = BeautifulSoup(html, "html.parser")
        form = soup.find("form", action=re.compile("procedimento_consultar_historico"))
        if form is None:
            return ""
        dados = self._campos_do_form(form)
        dados["hdnInfraPaginaAtual"] = str(pagina)
        url = urljoin(hist_url, (form.get("action") or "").replace("&amp;", "&"))
        resp = await self._post_form(url, dados, referer=hist_url)
        return resp.text if resp.status_code == 200 else ""

    async def listar_processos(
        self,
        detalhada: bool = True,
        pagina: int = 0,
        apenas_meus: bool = False,
        tipo: str = "",
        filtro: str = "",
    ) -> dict:
        """Lista processos da caixa da unidade atual via web scraper.

        Filtros server-side (POST form fields):
        - `apenas_meus=True`: hdnMeusProcessos=M (apenas atribuídos ao usuário logado)

        Filtros client-side (após fetch, em substring case-insensitive):
        - `tipo`: filtra pela coluna "Tipo" (apenas detalhada)
        - `filtro`: filtra por substring em qualquer campo de texto

        Retorna dict no formato:
            {
              "processos": [{...}, ...],
              "total_itens": N,            # total no servidor (antes de filtros client-side)
              "total_filtrados": N,        # após filtros client-side
              "pagina_atual": int,
              "tem_proxima": bool,
              "layout": "detalhada"|"resumida",
            }
        """
        _, html = await self.fetch_inbox(
            detalhada=detalhada, pagina=pagina, apenas_meus=apenas_meus
        )
        layout, rows = parse_inbox(html)

        # total_itens: vem dos hidden fields hdn{Selecao}NroItens (capturados
        # pelo _extract_main_form via fetch_inbox). Esses campos têm o total
        # da seleção atual no servidor, não só da página visível.
        if layout == "detalhada":
            total_servidor = int(self._form_hidden.get("hdnDetalhadoNroItens", "0") or "0")
        else:
            total_servidor = (
                int(self._form_hidden.get("hdnRecebidosNroItens", "0") or "0")
                + int(self._form_hidden.get("hdnGeradosNroItens", "0") or "0")
            )
        if total_servidor == 0:
            total_servidor = len(rows)

        # Filtros client-side: aplicados após o parse, sobre os rows.
        rows_filtrados = rows
        if tipo:
            tipo_lower = tipo.lower()
            rows_filtrados = [
                r for r in rows_filtrados
                if tipo_lower in (r.get("Tipo", "") or "").lower()
            ]
        if filtro:
            filtro_lower = filtro.lower()
            rows_filtrados = [
                r for r in rows_filtrados
                if any(
                    filtro_lower in str(v).lower()
                    for v in r.values()
                    if isinstance(v, (str, int, float))
                )
            ]

        return {
            "processos": rows_filtrados,
            "total_itens": total_servidor,
            "total_filtrados": len(rows_filtrados),
            "pagina_atual": pagina,
            "tem_proxima": len(rows) > 0 and (pagina + 1) * max(len(rows), 1) < total_servidor,
            "layout": layout,
        }


# ---------------------------------------------------------------------------
# Parsers de HTML (independentes de instância)
# ---------------------------------------------------------------------------

_RE_ID_QS = re.compile(r"\b(id_[a-z_]+)=(\d+)")
_RE_TOTAL_HISTORICO = re.compile(r"\(\s*([\d.]+)\s+registros?", re.I)


def _total_historico(html: str) -> Optional[int]:
    """Total de andamentos anunciado no título da tela do histórico.

    O SEI escreve "Lista de Andamentos (184 registros - 1 a 100)" — é o único
    lugar que denuncia que a página está cortada.
    """
    m = _RE_TOTAL_HISTORICO.search(html)
    return int(m.group(1).replace(".", "")) if m else None


def _parse_historico(html: str) -> list[dict[str, str]]:
    """Linhas da tabela de andamentos de uma página do histórico."""
    tbl = BeautifulSoup(html, "html.parser").find("table", id="tblHistorico")
    if tbl is None:
        return []
    linhas: list[dict[str, str]] = []
    for tr in tbl.find_all("tr")[1:]:  # pula header
        tds = tr.find_all("td")
        if len(tds) >= 4:
            linhas.append({
                "data_hora": tds[0].get_text(" ", strip=True),
                "unidade": tds[1].get_text(" ", strip=True),
                "usuario": tds[2].get_text(" ", strip=True),
                "descricao": tds[3].get_text(" ", strip=True),
            })
    return linhas


def parse_tabela(html: str, id_tabela: Optional[str] = None) -> tuple[list[str], list[dict]]:
    """Parser genérico das listagens do SEI (grid `infraTable`).

    Todas as telas de listagem do menu (unidades, blocos, marcadores, prazos,
    lixeira, sobrestados, ...) usam a mesma estrutura: um `<table>` com `<th>`
    de cabeçalho e uma linha por registro. Escolhe a tabela com mais colunas
    nomeadas e ao menos uma linha de dados — as demais na página são layout.

    De cada linha extrai, além das colunas: o `value` do checkbox de seleção
    (que é o id do registro), os `id_*` presentes nos links de ação, e os
    nomes das ações disponíveis.

    Retorna `(colunas, linhas)`.
    """
    soup = BeautifulSoup(html, "html.parser")
    candidatas = (
        soup.find_all("table", id=id_tabela) if id_tabela else soup.find_all("table")
    )

    melhor = None
    melhor_score = -1
    for t in candidatas:
        headers = [th.get_text(" ", strip=True) for th in t.find_all("th")]
        nomeadas = sum(1 for h in headers if h)
        linhas = [tr for tr in t.find_all("tr") if tr.find("td")]
        if not nomeadas or not linhas:
            continue
        score = nomeadas * 100 + len(linhas)
        if score > melhor_score:
            melhor, melhor_score = t, score
    if melhor is None:
        return ([], [])

    headers = [th.get_text(" ", strip=True) for th in melhor.find_all("th")]
    colunas = [h if h else f"col{i}" for i, h in enumerate(headers)]

    linhas: list[dict] = []
    for tr in melhor.find_all("tr"):
        tds = tr.find_all("td", recursive=False) or tr.find_all("td")
        if not tds:
            continue
        row: dict[str, Any] = {}

        chk = tr.find("input", attrs={"type": "checkbox"})
        if chk is not None and chk.get("value"):
            row["id"] = chk["value"]

        acoes: list[str] = []
        for a in tr.find_all("a", href=True):
            href = a["href"].replace("&amp;", "&")
            m = re.search(r"acao=([a-z0-9_]+)", href)
            if m and m.group(1) not in acoes:
                acoes.append(m.group(1))
            for campo, valor in _RE_ID_QS.findall(href):
                row.setdefault(campo, valor)

        for i, nome in enumerate(colunas):
            if i >= len(tds):
                break
            texto = tds[i].get_text(" ", strip=True)
            if not texto:
                continue
            if nome.lower() in ("ações", "acoes", "ação", "acao"):
                continue
            row[nome] = texto

        if acoes:
            row["acoes"] = acoes
        # linha sem nenhuma coluna textual é separador/rodapé de paginação
        if any(k for k in row if k not in ("id", "acoes")):
            linhas.append(row)

    return (colunas, linhas)


_RE_META_PESQUISA = re.compile(
    r"Unidade:\s*(?P<unidade>\S+)\s*"
    r"(?:Usu[áa]rio:\s*(?P<usuario>\S+)\s*)?"
    r"(?:Inclus[ãa]o:\s*(?P<inclusao>[\d/]+))?"
)


def parse_pesquisa(html: str) -> list[dict]:
    """Extrai os resultados da tela de pesquisa (`table.pesquisaResultado`).

    O resultado não é um grid: cada registro ocupa três `<tr>` — título com os
    links assinados, trecho do texto casado (`td.pesquisaSnippet`) e uma linha
    de metadados ("Unidade: … Usuário: … Inclusão: …"). Por isso não passa pelo
    `parse_tabela`, que espera cabeçalho.
    """
    soup = BeautifulSoup(html, "html.parser")
    tabela = soup.find("table", class_="pesquisaResultado")
    if tabela is None:
        return []

    itens: list[dict] = []
    for tr in tabela.find_all("tr", class_="pesquisaTituloRegistro"):
        item: dict[str, Any] = {}
        img = tr.find("img", class_="arvore")
        if img is not None and img.get("title"):
            item["titulo"] = img["title"].strip()
        protocolo = tr.find("a", class_="protocoloNormal")
        if protocolo is not None:
            item["protocolo"] = protocolo.get_text(" ", strip=True)
            if protocolo.get("title"):
                item.setdefault("tipo", protocolo["title"].strip())
        for a in tr.find_all("a", href=True):
            href = a["href"].replace("&amp;", "&")
            for campo, valor in _RE_ID_QS.findall(href):
                item.setdefault(campo, valor)
            # o href do resultado é assinado e já aponta o documento: é o único
            # jeito de abrir documento que a árvore não carregou (pasta fechada)
            if "acao=procedimento_trabalhar" in href:
                item.setdefault("link", href)

        for irmao in tr.find_next_siblings("tr"):
            if "pesquisaTituloRegistro" in (irmao.get("class") or []):
                break
            snippet = irmao.find("td", class_="pesquisaSnippet")
            if snippet is not None:
                texto = snippet.get_text(" ", strip=True)
                if texto and texto != "...":
                    item["trecho"] = texto
                continue
            texto = irmao.get_text(" ", strip=True)
            m = _RE_META_PESQUISA.search(texto)
            if m:
                item.update({k: v for k, v in m.groupdict().items() if v})

        if item:
            itens.append(item)
    return itens


def parse_arvore_nos(html: str) -> list[dict]:
    """Extrai o array `Nos[]` do JS de arvore_montar.php.

    Cada nó é construído como `Nos[i] = new infraArvoreNo(tipo, id, pai, link,
    target, label, tooltip, icone, ...)`. Retorna lista de dicts com as
    primeiras 8 posições nomeadas. O primeiro elemento (Nos[0]) é a raiz —
    o próprio processo.
    """
    out: list[dict] = []
    for m in re.finditer(
        r"Nos\[\d+\]\s*=\s*new infraArvoreNo\(([^;]*?)\);",
        html,
        re.S,
    ):
        args_str = m.group(1)
        # tokenizer simples: separa por vírgula respeitando aspas
        args: list[str] = []
        cur = ""
        in_str = False
        quote_char = None
        for ch in args_str:
            if in_str:
                cur += ch
                if ch == quote_char:
                    in_str = False
            elif ch in ('"', "'"):
                in_str = True
                quote_char = ch
                cur += ch
            elif ch == ",":
                args.append(cur.strip())
                cur = ""
            else:
                cur += ch
        if cur.strip():
            args.append(cur.strip())

        def unquote(s: str) -> str:
            s = s.strip()
            if s in ("null", ""):
                return ""
            if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
                return s[1:-1]
            return s

        if len(args) >= 7:
            out.append({
                "tipo_no": unquote(args[0]),
                "id": unquote(args[1]),
                "pai": unquote(args[2]),
                "link": unquote(args[3]),
                "target": unquote(args[4]),
                "label": unquote(args[5]),
                "tooltip": unquote(args[6]),
                "icone": unquote(args[7]) if len(args) > 7 else "",
            })
    return out


_RE_PARENS = re.compile(r"^\s*\(\s*|\s*\)\s*$")
# Parseia label de documento: "Despacho GPF 2874369" ou "Relatório (2869849)"
_RE_DOC_LABEL = re.compile(
    r"^(.+?)\s+([A-Z][A-Z0-9/_-]+)\s+(\d+)$"           # interno: Tipo SIGLA NUMERO
    r"|^(.+?)\s+\((\d+)\)$"                               # externo: Tipo (NUMERO)
    r"|^(.+?)\s+([A-Z][A-Z0-9/_-]+)\s+(\d+)\s+\((\d+)\)$"  # misto: Tipo SIGLA NUMERO (SEI)
)


_RE_TOOLTIP = re.compile(
    r"infraTooltipMostrar\(\s*'([^']*)'\s*,\s*'([^']*)'\s*\)"
)


def _parse_doc_label(label: str) -> dict:
    """Parseia o label de um nó DOCUMENTO da árvore do SEI.

    Formatos conhecidos:
    - Interno: "Despacho GPF 2874369"  → tipo=Despacho, sigla=GPF, numero=2874369
    - Externo: "Relatório Geral (2869849)" → tipo=Relatório Geral, numero=2869849
    - Misto:   "Comprovante de envio e-CGU - SA 4 (2869849)"

    Retorna dict com chaves opcionais: tipo_documento, sigla_unidade, numero_sei.
    """
    result: dict[str, str] = {}
    if not label:
        return result

    # Tenta formato interno: "Tipo SIGLA NUMERO"
    m = re.match(r"^(.+?)\s+([A-Z][A-Z0-9/_-]+)\s+(\d+)$", label)
    if m:
        result["tipo_documento"] = m.group(1).strip()
        result["sigla_unidade"] = m.group(2)
        result["numero_sei"] = m.group(3)
        return result

    # Tenta formato com parênteses: "Tipo (NUMERO)" ou "Tipo SIGLA (NUMERO)"
    m = re.match(r"^(.+?)\s+\((\d+)\)$", label)
    if m:
        corpo = m.group(1).strip()
        result["numero_sei"] = m.group(2)
        # tenta extrair sigla do corpo: "Comprovante e-CGU - SA 4"
        m2 = re.match(r"^(.+?)\s+([A-Z][A-Z0-9/_-]+)\s+\d*$", corpo)
        if m2:
            result["tipo_documento"] = m2.group(1).strip()
            result["sigla_unidade"] = m2.group(2)
        else:
            result["tipo_documento"] = corpo
        return result

    # fallback: label inteiro como tipo
    # tenta ao menos extrair o número no final
    m = re.search(r"(\d{5,})$", label)
    if m:
        result["numero_sei"] = m.group(1)
        result["tipo_documento"] = label[: m.start()].strip()
    else:
        result["tipo_documento"] = label
    return result


def _extract_tooltip(link_tag, row: dict) -> None:
    """Extrai especificacao e tipo do onmouseover do link do processo.

    O SEI renderiza um tooltip JS em TODOS os links de processo da inbox:
        onmouseover="return infraTooltipMostrar('Especificação','Tipo Processual')"

    Esse tooltip contém a especificação INDEPENDENTE de a coluna estar
    habilitada no painel — é sempre renderizado.
    """
    mouseover = link_tag.get("onmouseover", "")
    m = _RE_TOOLTIP.search(mouseover)
    if m:
        especificacao = m.group(1).strip()
        tipo_tooltip = m.group(2).strip()
        if especificacao:
            row["especificacao"] = especificacao
        if tipo_tooltip and "Tipo" not in row:
            row["tipo"] = tipo_tooltip


def parse_inbox(html: str) -> tuple[str, list[dict]]:
    """Parseia o HTML de procedimento_controlar.php e extrai lista de processos.

    Suporta dois layouts:
    - **Detalhada**: tabela única `tblProcessosDetalhado` com colunas
      configuráveis (Tipo, Especificação, Interessados, etc.)
    - **Resumida**: duas tabelas `tblProcessosRecebidos` + `tblProcessosGerados`
      (default do SEI quando o usuário não trocou para Detalhada)

    Retorna tupla `(layout, rows)` onde layout in {'detalhada','resumida','desconhecido'}.
    """
    soup = BeautifulSoup(html, "html.parser")
    rows: list[dict] = []

    tbl = soup.find("table", id="tblProcessosDetalhado")
    if tbl:
        first_tr = tbl.find("tr")
        if first_tr is None:
            return ("detalhada", [])
        ths = first_tr.find_all("th")
        headers = [th.get_text(" ", strip=True) for th in ths]
        # 4 primeiras colunas tipicamente sem header textual:
        # checkbox / status icons / Processo / Atribuição
        col_names: list[str] = []
        for i, h in enumerate(headers):
            if h:
                col_names.append(h)
            else:
                col_names.append(
                    {0: "_check", 1: "icones", 2: "_processo", 3: "atribuicao"}.get(i, f"col{i}")
                )

        for tr in tbl.find_all("tr", id=re.compile(r"^P\d+$")):
            tds = tr.find_all("td", recursive=False)
            row: dict[str, Any] = {"id_procedimento": tr["id"][1:]}
            link = tr.find("a", href=re.compile(r"acao=procedimento_trabalhar"))
            if link is not None:
                row["protocolo"] = link.get_text(" ", strip=True)
                # Especificação + tipo estão no tooltip do link do processo:
                # onmouseover="return infraTooltipMostrar('Especificação','Tipo')"
                # Disponível INDEPENDENTE de a coluna estar habilitada no painel.
                _extract_tooltip(link, row)
            if len(tds) >= 2:
                icones = []
                for img in tds[1].find_all("img"):
                    title = img.get("title") or img.get("alt") or ""
                    if title:
                        icones.append(title.strip())
                if icones:
                    row["icones"] = icones
            for i, name in enumerate(col_names):
                if name.startswith("_") or name == "icones":
                    continue
                if i < len(tds):
                    val = tds[i].get_text(" ", strip=True)
                    if val:
                        if name == "atribuicao":
                            val = _RE_PARENS.sub("", val).strip()
                        row[name] = val
            rows.append(row)
        return ("detalhada", rows)

    # Resumida — fallback
    found_any = False
    for tbl_id, origem in [
        ("tblProcessosRecebidos", "recebido"),
        ("tblProcessosGerados", "gerado"),
    ]:
        tbl = soup.find("table", id=tbl_id)
        if tbl is None:
            continue
        found_any = True
        for tr in tbl.find_all("tr", id=re.compile(r"^P\d+$")):
            tds = tr.find_all("td", recursive=False)
            row: dict[str, Any] = {
                "id_procedimento": tr["id"][1:],
                "origem": origem,
            }
            link = tr.find("a", href=re.compile(r"acao=procedimento_trabalhar"))
            if link is not None:
                row["protocolo"] = link.get_text(" ", strip=True)
                _extract_tooltip(link, row)
            if len(tds) >= 2:
                icones = []
                for img in tds[1].find_all("img"):
                    title = img.get("title") or img.get("alt") or ""
                    if title:
                        icones.append(title.strip())
                if icones:
                    row["icones"] = icones
            if len(tds) >= 4:
                atrib_text = _RE_PARENS.sub("", tds[-1].get_text(" ", strip=True)).strip()
                if atrib_text:
                    row["atribuicao"] = atrib_text
            rows.append(row)

    if found_any:
        return ("resumida", rows)
    return ("desconhecido", [])
