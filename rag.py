# rag.py
"""
RAG (Retrieval-Augmented Generation) do CyberShield.

Usa embeddings da **Voyage AI** (modelo `voyage-3-large`) — parceira oficial
de embeddings da Anthropic, já que a própria Claude não tem modelo de
embeddings próprio. Em vez de despejar todos os logs simulados no contexto
do Agente Monitor, este módulo faz uma busca semântica e devolve apenas os
`k` logs mais relevantes para a pergunta/objetivo do analista.

Guardrail de retrieval: a busca só acontece sobre a fonte `logs_simulados`,
que já passou pela whitelist em `guards.guardrail_retrieval` (a leitura dos
dados brutos é feita por `retrieval.carregar_logs_simulados`, que já aplica
esse guardrail antes de qualquer embedding).

Fallback gracioso: se `VOYAGE_API_KEY` não estiver configurada, ou a chamada
à Voyage AI falhar por qualquer motivo (rede, cota, etc.), a busca semântica
é pulada e todos os logs simulados são usados — o mesmo comportamento do
pipeline sem RAG. Isso evita que o protótipo pare de funcionar em uma
apresentação por causa de uma chave de API extra não configurada.
"""

import logging
import os
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv

from retrieval import carregar_logs_simulados

load_dotenv()
logger = logging.getLogger("cybershield")

VOYAGE_API_KEY = os.getenv("VOYAGE_API_KEY")
MODELO_EMBEDDING = "voyage-3-large"

# Índice em memória (embute cada log uma única vez por execução do processo,
# evitando reprocessar embeddings a cada pergunta do analista).
_indice: Optional[List[Dict[str, Any]]] = None


def _texto_do_log(log: Dict[str, Any]) -> str:
    return (
        f"IP {log['origem_ip']}, usuário {log['usuario']}, serviço {log['servico']}: "
        f"{log['evento']}"
    )


def _cosine_sim(a, b) -> float:
    import numpy as np
    a, b = np.array(a), np.array(b)
    denom = (np.linalg.norm(a) * np.linalg.norm(b)) or 1e-8
    return float(np.dot(a, b) / denom)


def _construir_indice() -> List[Dict[str, Any]]:
    """Carrega os logs simulados (via retrieval.py, já sob o guardrail de retrieval) e embute cada um, com cache em memória."""
    global _indice
    if _indice is not None:
        return _indice

    logs = carregar_logs_simulados()
    _indice = [{"log": log, "texto": _texto_do_log(log), "embedding": None} for log in logs]

    if not VOYAGE_API_KEY:
        logger.info("RAG: VOYAGE_API_KEY não configurada — RAG desativado, fallback para todos os logs.")
        return _indice

    try:
        import voyageai
        client = voyageai.Client(api_key=VOYAGE_API_KEY)
        textos = [item["texto"] for item in _indice]
        resultado = client.embed(textos, model=MODELO_EMBEDDING, input_type="document")
        for item, emb in zip(_indice, resultado.embeddings):
            item["embedding"] = emb
    except Exception as e:  # noqa: BLE001
        logger.warning("RAG: falha ao gerar embeddings via Voyage AI (%s). Fallback para todos os logs.", e)

    return _indice


def buscar_logs_relevantes(pergunta: str, k: int = 4) -> List[Dict[str, Any]]:
    """
    Busca semântica (RAG) sobre os logs simulados: embute `pergunta` com a
    Voyage AI e retorna os `k` logs mais similares (maior similaridade de
    cosseno). Se a Voyage AI não estiver disponível, retorna todos os logs
    (fallback, equivalente a rodar sem RAG).
    """
    indice = _construir_indice()

    sem_embeddings = any(item["embedding"] is None for item in indice)
    if not VOYAGE_API_KEY or sem_embeddings:
        return [item["log"] for item in indice]

    try:
        import voyageai
        client = voyageai.Client(api_key=VOYAGE_API_KEY)
        resultado = client.embed([pergunta], model=MODELO_EMBEDDING, input_type="query")
        emb_pergunta = resultado.embeddings[0]
    except Exception as e:  # noqa: BLE001
        logger.warning("RAG: falha ao embutir a pergunta (%s). Fallback para todos os logs.", e)
        return [item["log"] for item in indice]

    ranqueados = sorted(
        indice,
        key=lambda item: _cosine_sim(emb_pergunta, item["embedding"]),
        reverse=True,
    )
    return [item["log"] for item in ranqueados[:k]]


def rag_disponivel() -> bool:
    """True se a Voyage AI está configurada (RAG ativo), False se está em modo fallback."""
    return bool(VOYAGE_API_KEY)
