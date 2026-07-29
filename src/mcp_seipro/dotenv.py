"""Carga de variáveis de ambiente a partir de um arquivo .env.

Existe para tirar credencial de dentro da configuração do cliente MCP, que em
geral fica versionada ou sincronizada. Sem dependência externa: o formato
aceito é o subconjunto que interessa (KEY=VALOR, aspas opcionais, `#` como
comentário, linhas em branco ignoradas).

Precedência: o que já está no ambiente vence o arquivo. Assim dá para
sobrescrever pontualmente sem editar o .env.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


def _candidatos(caminho: Optional[str]) -> list[Path]:
    if caminho:
        return [Path(caminho).expanduser()]
    return [
        Path(os.environ["SEI_ENV_FILE"]).expanduser()
        if os.environ.get("SEI_ENV_FILE") else None,
        Path.cwd() / ".env",
        Path(__file__).resolve().parent.parent.parent / ".env",
        Path.home() / ".sei" / ".env",
    ]


def carregar_env(caminho: Optional[str] = None) -> Optional[Path]:
    """Popula `os.environ` com o primeiro .env encontrado. Devolve o caminho usado."""
    for alvo in _candidatos(caminho):
        if alvo is None or not alvo.is_file():
            continue
        try:
            conteudo = alvo.read_text(encoding="utf-8")
        except OSError as e:
            logger.warning("Não consegui ler %s: %s", alvo, e)
            continue

        for linha in conteudo.splitlines():
            linha = linha.strip()
            if not linha or linha.startswith("#") or "=" not in linha:
                continue
            chave, _, valor = linha.partition("=")
            chave = chave.strip()
            if chave.startswith("export "):
                chave = chave[len("export "):].strip()
            valor = valor.strip()
            if len(valor) >= 2 and valor[0] == valor[-1] and valor[0] in "\"'":
                valor = valor[1:-1]
            # ambiente explícito vence o arquivo
            os.environ.setdefault(chave, valor)

        logger.info("Variáveis carregadas de %s", alvo)
        return alvo
    return None
