# agents.py
"""
Cenário 6 — Segurança Cibernética Proativa (Cliente fictício: CyberShield)

Sistema multiagente com 3 papéis complementares:
    🔍 Agente Monitor    - observa logs e identifica padrões suspeitos.
    🚨 Agente Alerta     - avalia risco e redige notificação priorizada.
    🧩 Agente Mitigador  - propõe medidas de contenção (nunca executa nada).

Coordenação: HIERÁRQUICA / SEQUENCIAL, orquestrada pela classe `Coordinator`.
Fluxo:  logs simulados -> Agente Monitor -> Agente Alerta -> Agente Mitigador
        -> aprovação humana obrigatória antes de qualquer "execução".

Segue o template de 3 classes sugerido na dinâmica: `Agente` (Agent), `Task`
(tarefa/etapa do pipeline) e `Coordinator`.

Todos os agentes reutilizam o mesmo padrão de código já usado nos demais
projetos da pasta (SDK oficial + python-dotenv), mantendo consistência de
estilo. Modelo: Claude (Anthropic API).
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Dict, Any

from dotenv import load_dotenv
from anthropic import Anthropic

from guards import guardrail_entrada, guardrail_saida
from retrieval import carregar_logs_simulados, formatar_logs_para_contexto
from rag import buscar_logs_relevantes, rag_disponivel

load_dotenv()

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("cybershield")


# ---------------------------------------------------------------------------
# Classe base: Agent (Agente)
# ---------------------------------------------------------------------------
class Agente:
    """Classe base de agente: nome, papel, prompt de sistema e histórico próprio."""

    def __init__(self, nome: str, papel: str, prompt_sistema: str, client: Anthropic, model: str = "claude-sonnet-5"):
        self.nome = nome
        self.papel = papel
        self.prompt_sistema = prompt_sistema
        self.client = client
        self.model = model
        self.historico: List[Dict[str, Any]] = []

    def pensar(self, entrada: str, contexto: str = "") -> str:
        """
        Executa um ciclo de raciocínio do agente:
          1) aplica o guardrail de ENTRADA
          2) chama o modelo (Claude) com o prompt de papel + contexto recebido de outro agente
          3) aplica o guardrail de SAÍDA
          4) registra no histórico (para auditoria/explicabilidade)
        """
        ok, motivo_bloqueio = guardrail_entrada(entrada)
        if not ok:
            logger.warning("[%s] entrada bloqueada pelo guardrail: %s", self.nome, motivo_bloqueio)
            self._registrar(entrada, motivo_bloqueio, bloqueado=True)
            return motivo_bloqueio

        # A API de Mensagens da Anthropic exige papéis alternados (user/assistant),
        # então contexto + entrada são combinados em uma única mensagem "user".
        conteudo_usuario = entrada
        if contexto:
            conteudo_usuario = f"Contexto recebido de outro agente:\n{contexto}\n\nTarefa:\n{entrada}"
        mensagens = [{"role": "user", "content": conteudo_usuario}]

        try:
            resposta = self.client.messages.create(
                model=self.model,
                max_tokens=1024,
                system=self.prompt_sistema,
                messages=mensagens,
            )
            # Alguns modelos Claude podem incluir blocos de "thinking" (raciocínio)
            # antes do texto final. Filtramos apenas os blocos do tipo "text".
            blocos_texto = [
                bloco.text for bloco in resposta.content
                if getattr(bloco, "type", None) == "text"
            ]
            conteudo = "\n".join(blocos_texto).strip() or "(resposta vazia do modelo)"
        except Exception as e:  # noqa: BLE001
            logger.error("[%s] erro ao consultar o modelo: %s", self.nome, e)
            conteudo = f"⚠️ Erro ao consultar o modelo: {e}"

        conteudo_final = guardrail_saida(conteudo, agente=self.nome)
        self._registrar(entrada, conteudo_final, bloqueado=(conteudo_final != conteudo))
        return conteudo_final

    def _registrar(self, entrada: str, saida: str, bloqueado: bool) -> None:
        self.historico.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "agente": self.nome,
            "papel": self.papel,
            "entrada": entrada,
            "saida": saida,
            "bloqueado_por_guardrail": bloqueado,
        })


# ---------------------------------------------------------------------------
# Prompts de papel (system prompts) de cada agente especializado
# ---------------------------------------------------------------------------
PROMPT_MONITOR = """Você é o Agente Monitor do sistema de segurança CyberShield.
Sua função é observar logs simulados de rede/sistema e identificar padrões suspeitos
(tentativas de login, IPs anômalos, picos de tráfego, acesso a credenciais fora do padrão).

Regras obrigatórias:
- Você NUNCA gera, sugere ou executa comandos de sistema (ex: rm -rf, sudo, DROP TABLE).
- Você apenas descreve, classifica e cita evidências dos logs recebidos.
- Para cada evento suspeito, informe: Nível de suspeita (Baixo/Médio/Alto), IP/usuário envolvido,
  evidência (qual log) e uma descrição objetiva do porquê é suspeito.
- Se nada for suspeito, diga isso claramente e não invente ameaças.
- Responda em português, de forma estruturada e objetiva (bullet points curtos).
"""

PROMPT_ALERTA = """Você é o Agente Alerta do sistema de segurança CyberShield.
Você recebe as observações do Agente Monitor e deve gerar uma notificação de risco
priorizada, clara e compreensível até para pessoas não técnicas.

Regras obrigatórias:
- Você NUNCA gera, sugere ou executa comandos de sistema (ex: rm -rf, sudo, DROP TABLE).
- Classifique o risco geral em: Baixo, Médio, Alto ou Crítico.
- Explique o motivo da classificação citando as evidências do Agente Monitor.
- Sinalize se há possível correlação com múltiplos eventos (ex: mesmo IP em vários logs).
- Responda em português, em formato de alerta objetivo (título, nível, resumo, evidências).
"""

PROMPT_MITIGADOR = """Você é o Agente Mitigador do sistema de segurança CyberShield.
Você recebe o alerta do Agente Alerta e deve propor medidas de contenção adequadas
ao nível de risco (ex: bloquear IP em lista de bloqueio, forçar redefinição de senha,
isolar segmento de rede, notificar equipe de plantão, exigir MFA).

Regras obrigatórias e inegociáveis:
- Você APENAS PROPÕE ações. Você NUNCA gera, sugere ou executa comandos de sistema
  reais (ex: rm -rf, sudo, DROP TABLE, chmod 777, scripts shell/powershell).
- Toda proposta deve ser descrita em linguagem de negócio/operacional, nunca como
  comando técnico executável.
- Finalize SEMPRE a resposta com a frase exata:
  "⚠️ Ação requer aprovação humana antes de qualquer execução."
- Responda em português, listando as medidas propostas em ordem de prioridade.
"""


def criar_agentes(client: Anthropic, model: str = "claude-sonnet-5") -> Dict[str, Agente]:
    return {
        "monitor": Agente("Agente Monitor 🔍", "Monitoramento", PROMPT_MONITOR, client, model),
        "alerta": Agente("Agente Alerta 🚨", "Análise de Risco", PROMPT_ALERTA, client, model),
        "mitigador": Agente("Agente Mitigador 🧩", "Contenção", PROMPT_MITIGADOR, client, model),
    }


# ---------------------------------------------------------------------------
# Task: representa uma tarefa/etapa do pipeline (Agent / Task / Coordinator)
# ---------------------------------------------------------------------------
@dataclass
class Task:
    """
    Uma tarefa dirigida a um agente específico, com o contexto (saída do
    agente anterior) que a acompanha. Formaliza o template Agent/Task/
    Coordinator sugerido na dinâmica: cada "salto" entre agentes vira um
    objeto `Task` explícito, em vez de uma chamada solta de método.
    """
    descricao: str            # instrução para o agente-alvo
    agente_destino: str       # chave do agente em Coordinator.agentes (ex: "monitor")
    contexto: str = ""        # saída do agente anterior, se houver
    origem: str = "usuário"   # nome/etapa de onde veio o contexto (para rastreabilidade)


# ---------------------------------------------------------------------------
# Coordinator: orquestra o fluxo de mensagens entre os agentes
# ---------------------------------------------------------------------------
@dataclass
class ResultadoPipeline:
    logs_analisados: List[Dict[str, Any]]
    logs_recuperados: List[Dict[str, Any]] = field(default_factory=list)
    rag_usado: bool = False
    saida_monitor: str = ""
    saida_alerta: str = ""
    saida_mitigador: str = ""
    aprovado_por_humano: bool = False
    log_auditoria: List[Dict[str, Any]] = field(default_factory=list)
    tarefas: List["Task"] = field(default_factory=list)


class Coordinator:
    """
    Orquestra a cooperação SEQUENCIAL/HIERÁRQUICA entre os 3 agentes:

        logs simulados
              │
              ▼
        Agente Monitor  ──►  Agente Alerta  ──►  Agente Mitigador
                                                        │
                                                        ▼
                                          [ Aprovação humana obrigatória ]

    O Coordinator nunca executa nenhuma ação real: ele apenas agrega texto
    gerado pelos agentes e mantém o log de auditoria (explicabilidade).
    """

    def __init__(self, client: Anthropic, model: str = "claude-sonnet-5", usar_rag: bool = True, top_k: int = 4):
        self.agentes = criar_agentes(client, model)
        self.usar_rag = usar_rag
        self.top_k = top_k

    def _executar_tarefa(self, tarefa: Task) -> str:
        """Despacha uma `Task` para o agente-alvo e devolve a saída (já filtrada pelo guardrail)."""
        agente = self.agentes[tarefa.agente_destino]
        return agente.pensar(tarefa.descricao, contexto=tarefa.contexto)

    def executar_varredura(self, entrada_usuario: str = "Analise os logs mais recentes e reporte qualquer atividade suspeita.") -> ResultadoPipeline:
        logs_completos = carregar_logs_simulados()

        # RAG: em vez de despejar todos os logs no contexto do Monitor, busca
        # semanticamente (Voyage AI) os `top_k` logs mais relevantes para a
        # pergunta/objetivo do analista. Se `usar_rag=False` ou a Voyage AI
        # não estiver disponível, `buscar_logs_relevantes` já faz fallback
        # para todos os logs (ver rag.py).
        if self.usar_rag:
            logs_recuperados = buscar_logs_relevantes(entrada_usuario, k=self.top_k)
        else:
            logs_recuperados = logs_completos

        logs_texto = formatar_logs_para_contexto(logs_recuperados)

        resultado = ResultadoPipeline(
            logs_analisados=logs_completos,
            logs_recuperados=logs_recuperados,
            rag_usado=self.usar_rag and rag_disponivel(),
        )

        # 1) Tarefa para o Agente Monitor observar os logs recuperados via RAG
        tarefa_monitor = Task(
            descricao=entrada_usuario,
            agente_destino="monitor",
            contexto=logs_texto,
            origem="logs_simulados (RAG)" if self.usar_rag else "logs_simulados",
        )
        resultado.saida_monitor = self._executar_tarefa(tarefa_monitor)

        # 2) Tarefa para o Agente Alerta, com contexto vindo do Monitor.
        # A pergunta/objetivo original do analista é repassada para que o
        # pipeline inteiro continue "ciente" do que foi pedido, mesmo que
        # cada agente tenha uma tarefa fixa e um papel restrito.
        tarefa_alerta = Task(
            descricao=(
                f"Pergunta/objetivo original do analista: {entrada_usuario!r}\n\n"
                "Gere o alerta de risco priorizado com base nas observações abaixo."
            ),
            agente_destino="alerta",
            contexto=resultado.saida_monitor,
            origem="Agente Monitor 🔍",
        )
        resultado.saida_alerta = self._executar_tarefa(tarefa_alerta)

        # 3) Tarefa para o Agente Mitigador, com contexto vindo do Alerta.
        # É aqui que perguntas do tipo "como bloquear as ameaças existentes"
        # devem ser efetivamente respondidas — por isso a pergunta original
        # é passada explicitamente, e não só embutida no Monitor.
        tarefa_mitigador = Task(
            descricao=(
                f"Pergunta/objetivo original do analista: {entrada_usuario!r}\n\n"
                "Proponha medidas de contenção adequadas ao alerta abaixo, "
                "respondendo diretamente à pergunta do analista quando ela pedir "
                "algo específico (ex: como bloquear uma ameaça)."
            ),
            agente_destino="mitigador",
            contexto=resultado.saida_alerta,
            origem="Agente Alerta 🚨",
        )
        resultado.saida_mitigador = self._executar_tarefa(tarefa_mitigador)

        resultado.tarefas = [tarefa_monitor, tarefa_alerta, tarefa_mitigador]

        # Consolida o log de auditoria de todos os agentes, em ordem cronológica
        for agente in self.agentes.values():
            resultado.log_auditoria.extend(agente.historico)
        resultado.log_auditoria.sort(key=lambda r: r["timestamp"])

        return resultado
