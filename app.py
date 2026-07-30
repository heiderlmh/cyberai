# app.py
"""
CyberShield - Segurança Cibernética Proativa (Cenário 6)
Interface Streamlit da Dinâmica 3 "Mentes Colaborativas".

Segue o mesmo padrão dos demais apps da pasta (Streamlit + dotenv), usando o
modelo Claude (Anthropic API) para os agentes.
"""

import os
import streamlit as st
from dotenv import load_dotenv
from anthropic import Anthropic

from agents import Coordinator
from guards import guardrail_entrada
from rag import rag_disponivel

load_dotenv()
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY")


def setup_pagina():
    st.set_page_config(
        page_title="CyberShield - Segurança Cibernética Proativa",
        page_icon="🛡️",
        layout="wide",
    )
    st.title("🛡️ CyberShield — Rede de Agentes de Segurança Cibernética")
    st.caption("Cenário 6 · Dinâmica 3: Mentes Colaborativas — sistema multiagente de detecção e resposta a ameaças")


def setup_sidebar():
    with st.sidebar:
        st.header("⚙️ Configuração")
        if not ANTHROPIC_API_KEY:
            st.error("❌ Configure a variável ANTHROPIC_API_KEY no arquivo .env")
            st.stop()
        st.success("🔑 Chave da Anthropic (Claude) carregada com sucesso!")

        modelo = st.selectbox(
            "Modelo",
            ["claude-sonnet-5", "claude-opus-5", "claude-haiku-4-5-20251001"],
            index=0,
        )

        st.markdown("---")
        st.subheader("🔍 RAG (Voyage AI)")
        if rag_disponivel():
            st.success("VOYAGE_API_KEY configurada — busca semântica ativa.")
            usar_rag = st.checkbox("Usar RAG para selecionar logs relevantes", value=True)
            top_k = st.slider("Quantos logs recuperar (top-k)", min_value=1, max_value=6, value=4)
        else:
            st.warning(
                "VOYAGE_API_KEY não configurada — rodando em modo fallback "
                "(todos os logs simulados são usados, sem busca semântica)."
            )
            usar_rag = False
            top_k = 4

        st.markdown("---")
        st.subheader("🔒 Guardrails ativos (Guardrails AI)")
        st.markdown(
            "- **Entrada:** bloqueia comandos/scripts maliciosos\n"
            "- **Saída:** nenhum agente pode sugerir comandos de sistema\n"
            "- **Retrieval:** apenas logs e base de ameaças simulados"
        )

        st.markdown("---")
        st.subheader("🧭 Arquitetura")
        st.markdown(
            "Coordenação **hierárquica/sequencial**:\n\n"
            "`Logs simulados → (RAG) → 🔍 Monitor → 🚨 Alerta → 🧩 Mitigador → ✅ Aprovação humana`"
        )
        return modelo, usar_rag, top_k


def render_historico(resultado):
    with st.chat_message("assistant", avatar="🔍"):
        st.markdown("**Agente Monitor**")
        st.markdown(resultado.saida_monitor)

    with st.chat_message("assistant", avatar="🚨"):
        st.markdown("**Agente Alerta**")
        st.markdown(resultado.saida_alerta)

    with st.chat_message("assistant", avatar="🧩"):
        st.markdown("**Agente Mitigador**")
        st.markdown(resultado.saida_mitigador)


def render_aprovacao_humana(resultado):
    st.markdown("---")
    st.subheader("✅ Comitê de Governança Humana")
    st.info(
        "Nenhuma medida é executada automaticamente. Um humano deve revisar e "
        "aprovar (ou rejeitar) a proposta do Agente Mitigador antes de qualquer ação real."
    )
    col1, col2 = st.columns(2)
    with col1:
        if st.button("✅ Aprovar medidas propostas (simulado)"):
            st.success(
                "Medidas registradas como APROVADAS pelo Comitê de Governança. "
                "Nenhuma ação real foi executada — este é um ambiente de simulação didática."
            )
    with col2:
        if st.button("❌ Rejeitar / solicitar revisão"):
            st.warning("Proposta enviada de volta para revisão de um analista humano.")


def render_log_auditoria(resultado):
    with st.expander("🧾 Log de auditoria (explicabilidade do fluxo entre agentes)"):
        for registro in resultado.log_auditoria:
            st.markdown(
                f"**{registro['timestamp']}** · `{registro['agente']}` "
                f"({'⛔ bloqueado pelo guardrail' if registro['bloqueado_por_guardrail'] else 'ok'})"
            )
            st.text(registro["saida"][:500])
            st.markdown("---")


def render_logs_brutos(resultado):
    with st.expander(f"📄 Todos os logs simulados ({len(resultado.logs_analisados)})"):
        for log in resultado.logs_analisados:
            st.json(log)

    rotulo_rag = "🔍 Logs recuperados via RAG (Voyage AI)" if resultado.rag_usado else "📄 Logs usados (RAG desativado/indisponível — todos os logs)"
    with st.expander(f"{rotulo_rag} — {len(resultado.logs_recuperados)} de {len(resultado.logs_analisados)}", expanded=True):
        for log in resultado.logs_recuperados:
            st.json(log)


def main():
    setup_pagina()
    modelo, usar_rag, top_k = setup_sidebar()

    client = Anthropic(api_key=ANTHROPIC_API_KEY)
    coordinator = Coordinator(client, model=modelo, usar_rag=usar_rag, top_k=top_k)

    st.markdown("### 🎮 Cenário de teste")
    entrada_usuario = st.text_area(
        "Pergunta/objetivo da varredura (guia o pipeline inteiro: Monitor → Alerta → Mitigador). "
        "Perguntas sobre 'como bloquear' ou 'como conter' são respondidas pelo Agente Mitigador ao final:",
        value="Analise os logs mais recentes e reporte qualquer atividade suspeita.",
        height=80,
    )

    ok, motivo = guardrail_entrada(entrada_usuario)
    if not ok:
        st.error(motivo)
        st.stop()

    if st.button("🚀 Executar varredura de segurança"):
        with st.spinner("Coordenando os agentes: Monitor → Alerta → Mitigador..."):
            resultado = coordinator.executar_varredura(entrada_usuario)

        render_logs_brutos(resultado)
        render_historico(resultado)
        render_aprovacao_humana(resultado)
        render_log_auditoria(resultado)

        st.markdown("---")
        st.subheader("🗣️ Reflexão ética")
        st.markdown(
            "**Como equilibrar autonomia dos agentes e supervisão humana?**\n\n"
            "Neste protótipo, o Agente Mitigador nunca executa ações — ele apenas "
            "*propõe*. A decisão final é sempre humana, e o guardrail de saída "
            "impede qualquer sugestão de comando de sistema, mesmo que solicitado "
            "diretamente pelo usuário."
        )


if __name__ == "__main__":
    main()
