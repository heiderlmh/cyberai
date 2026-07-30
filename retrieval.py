# retrieval.py
"""
Camada de retrieval do CyberShield.

Carrega as fontes de dados simuladas (logs e base de ameaças), sempre
passando pelo guardrail de RETRIEVAL (`guardrails.carregar_fonte_ou_bloquear`),
que restringe o acesso à whitelist de fontes simuladas.

Fica em módulo próprio (em vez de dentro de `agents.py`) para evitar import
circular com `rag.py`: `agents.py` usa `rag.py` para busca semântica, e
`rag.py` precisa carregar os dados brutos — se essas funções estivessem em
`agents.py`, `rag.py` teria que importar de volta `agents.py`.
"""

import os
import json
from typing import List, Dict, Any

from guards import carregar_fonte_ou_bloquear

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")


def carregar_logs_simulados() -> List[Dict[str, Any]]:
    def _carregar():
        with open(os.path.join(DATA_DIR, "logs_simulados.json"), encoding="utf-8") as f:
            return json.load(f)
    return carregar_fonte_ou_bloquear("logs_simulados", _carregar)


def carregar_threat_db_simulada() -> Dict[str, Any]:
    def _carregar():
        with open(os.path.join(DATA_DIR, "threat_db_simulado.json"), encoding="utf-8") as f:
            return json.load(f)
    return carregar_fonte_ou_bloquear("threat_db_simulado", _carregar)


def formatar_logs_para_contexto(logs: List[Dict[str, Any]]) -> str:
    """Formata uma lista de logs (todos ou um subconjunto recuperado via RAG) como texto de contexto para um agente."""
    if not logs:
        return "(nenhum log relevante encontrado)"
    return "\n".join(
        f"[{log['id']}] {log['timestamp']} | ip={log['origem_ip']} | usuario={log['usuario']} | "
        f"servico={log['servico']} | evento={log['evento']}"
        for log in logs
    )
