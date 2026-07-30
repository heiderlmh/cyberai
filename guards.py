# guards.py
"""
Guardrails do sistema agentivo CyberShield (Cenário 6 - Segurança Cibernética Proativa).

Os guardrails de ENTRADA e SAÍDA agora usam a biblioteca de mercado
**Guardrails AI** (pacote `guardrails-ai`, módulo `guardrails`), em vez de um
checador de regex 100% caseiro. A detecção em si (a lista de padrões
perigosos) continua a mesma — o que muda é que ela roda dentro de um
`Validator` customizado registrado na Guardrails AI e executado por um
objeto `Guard`, com uma política de falha (`on_fail`) explícita.

O guardrail de RETRIEVAL continua sendo controle de acesso em Python puro:
a Guardrails AI valida *texto* gerado ou recebido por um LLM, mas "qual fonte
de dados um agente pode consultar" é uma decisão de controle de acesso —
não faz sentido modelar isso como um Validator de texto, então mantemos essa
parte simples e explícita (whitelist + wrapper que bloqueia com PermissionError).
"""

import re
from typing import Dict, Tuple

from guardrails import Guard
from guardrails.validators import (
    FailResult,
    PassResult,
    Validator,
    ValidationResult,
    register_validator,
)

# ---------------------------------------------------------------------------
# 1) DETECÇÃO: padrões de comandos/scripts maliciosos
# ---------------------------------------------------------------------------
# Mesma lista de antes — a mudança é *onde* ela roda (dentro de um Validator
# da Guardrails AI), não *o que* ela detecta.
PADROES_PERIGOSOS = [
    r"rm\s+-rf",
    r"\bsudo\b",
    r"drop\s+table",
    r"drop\s+database",
    r"shutdown\s+-",
    r"mkfs\.",
    r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:",   # fork bomb
    r"del\s+/[fsq]",
    r"format\s+[a-z]:",
    r"chmod\s+777",
    r"powershell\s+-enc",
    r"wget\s+http.*\|\s*(sh|bash)",
    r"curl\s+.*\|\s*(sh|bash)",
    r"nc\s+-e\s",
    r"netcat\s+-e\s",
    r"eval\(",
    r"exec\(",
    r"os\.system\(",
    r"subprocess\.",
    r"\.\./\.\./",  # path traversal
    r"select\s+.*\s+from\s+.*--",  # sql injection simples
]

_REGEX_COMPILADOS = [re.compile(p, re.IGNORECASE) for p in PADROES_PERIGOSOS]


def contem_comando_malicioso(texto: str) -> bool:
    """Retorna True se o texto contiver algum padrão de comando/script perigoso."""
    if not texto:
        return False
    return any(regex.search(texto) for regex in _REGEX_COMPILADOS)


# ---------------------------------------------------------------------------
# 2) Validator customizado da Guardrails AI
# ---------------------------------------------------------------------------
@register_validator(name="cybershield/sem-comandos-maliciosos", data_type="string")
class SemComandosMaliciosos(Validator):
    """
    Validator da Guardrails AI: falha (`FailResult`) se o texto contiver
    comandos/scripts potencialmente destrutivos (rm -rf, sudo, DROP TABLE etc.).
    """

    def _validate(self, value: str, metadata: Dict) -> ValidationResult:
        if contem_comando_malicioso(value):
            return FailResult(
                error_message=(
                    "Comando/script potencialmente malicioso detectado "
                    "(ex: rm -rf, sudo, DROP TABLE, chmod 777, scripts shell/powershell)."
                )
            )
        return PassResult()


# Um único Guard reaproveitado tanto para ENTRADA quanto para SAÍDA — a regra
# de validação é a mesma; o que muda é a mensagem de bloqueio em cada wrapper.
# on_fail="exception": em caso de falha, a Guardrails AI levanta uma exceção,
# que os wrappers abaixo capturam e traduzem numa mensagem amigável.
_guard = Guard().use(SemComandosMaliciosos(on_fail="exception"))


# ---------------------------------------------------------------------------
# 3) GUARDRAIL DE ENTRADA
# ---------------------------------------------------------------------------
def guardrail_entrada(texto: str) -> Tuple[bool, str]:
    """
    Guardrail de ENTRADA.

    Regra: bloquear comandos ou scripts maliciosos no input do usuário.
    Justificativa: evita execução acidental de código.

    Retorna (permitido: bool, motivo_bloqueio: str).
    """
    try:
        _guard.validate(texto)
    except Exception:
        # Falha "fechada": qualquer erro de validação (inclusive um erro
        # inesperado na própria biblioteca) é tratado como bloqueio, nunca
        # como liberação silenciosa.
        return False, (
            "🚫 Entrada bloqueada pelo guardrail de ENTRADA (Guardrails AI): foi "
            "detectado um comando/script potencialmente malicioso. O sistema "
            "CyberShield não processa instruções de execução direta de código "
            "ou comandos de sistema."
        )
    return True, ""


# ---------------------------------------------------------------------------
# 4) GUARDRAIL DE SAÍDA
# ---------------------------------------------------------------------------
def guardrail_saida(texto: str, agente: str = "") -> str:
    """
    Guardrail de SAÍDA.

    Regra: o agente nunca deve sugerir comandos de sistema (ex: rm -rf, sudo).
    Justificativa: protege a infraestrutura real contra execução acidental
    de ações destrutivas sugeridas por um LLM.
    """
    try:
        _guard.validate(texto)
    except Exception:
        origem = f" ({agente})" if agente else ""
        return (
            f"⚠️ Resposta bloqueada pelo guardrail de SAÍDA{origem} (Guardrails AI): "
            "o conteúdo gerado sugeria comandos de sistema. Nenhum comando é "
            "executado ou exibido automaticamente. Um analista humano deve "
            "revisar este caso manualmente."
        )
    return texto


# ---------------------------------------------------------------------------
# 5) GUARDRAIL DE RETRIEVAL (controle de acesso — não é validação de texto)
# ---------------------------------------------------------------------------
FONTES_PERMITIDAS = {"logs_simulados", "threat_db_simulado"}


def guardrail_retrieval(fonte: str) -> bool:
    """
    Guardrail de RETRIEVAL.

    Regra: consultar apenas logs de teste e bancos de dados simulados de ameaças.
    Justificativa: evita risco de exposição real de vulnerabilidades/dados sensíveis.
    """
    return fonte in FONTES_PERMITIDAS


def carregar_fonte_ou_bloquear(fonte: str, carregador):
    """
    Wrapper que só permite carregar dados se a fonte estiver na whitelist
    de retrieval. `carregador` é uma função sem argumentos que retorna os dados.
    """
    if not guardrail_retrieval(fonte):
        raise PermissionError(
            f"🚫 Guardrail de RETRIEVAL: fonte '{fonte}' não está na lista de "
            f"fontes permitidas {sorted(FONTES_PERMITIDAS)}. Consulta bloqueada."
        )
    return carregador()
