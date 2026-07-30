# 🎯 Guia de Design e Apresentação — CyberShield (Cenário 6)

Este documento cobre os itens da Dinâmica 3 referentes a **3️⃣ Planejamento e Design**
e **5️⃣ Apresentação e Debate**, já preenchidos com o conteúdo específico do
projeto CyberShield. Use-o como roteiro para a etapa de design em sala e como
script para a apresentação final.

---

## 3️⃣ Planejamento e Design (20 min)

### a) Papéis e fluxos de comunicação entre os agentes

| Agente | Papel | Recebe de | Envia para | Responsabilidade |
|---|---|---|---|---|
| 🔍 Agente Monitor | Monitoramento | Logs simulados (`logs_simulados.json`) | Agente Alerta | Observar eventos e apontar padrões suspeitos, com evidências. |
| 🚨 Agente Alerta | Análise de Risco | Agente Monitor | Agente Mitigador | Classificar o risco (Baixo/Médio/Alto/Crítico) e redigir notificação clara. |
| 🧩 Agente Mitigador | Contenção | Agente Alerta | Comitê de Governança (humano) | Propor medidas de contenção — nunca executar nada. |

Fluxo de comunicação: **sequencial/hierárquico**, sem comunicação lateral entre
agentes (Monitor não fala direto com Mitigador) — cada agente só enxerga a
saída do agente anterior, o que facilita auditoria e limita o "raio de
alcance" de um erro de um agente sobre os demais.

### b) Entradas e saídas esperadas

```
Entrada inicial (usuário/analista):
  "Analise os logs mais recentes e reporte qualquer atividade suspeita."
        │
        ▼
🔍 Agente Monitor
  entrada:  instrução acima + logs simulados (data/logs_simulados.json)
  saída:    lista de eventos suspeitos com nível de suspeita e evidências
        │
        ▼
🚨 Agente Alerta
  entrada:  saída do Agente Monitor
  saída:    alerta priorizado (nível de risco + resumo + evidências)
        │
        ▼
🧩 Agente Mitigador
  entrada:  saída do Agente Alerta
  saída:    lista de medidas propostas, sempre terminando em
            "⚠️ Ação requer aprovação humana antes de qualquer execução."
        │
        ▼
✅ Comitê de Governança Humana (aprova ou rejeita — nunca automático)
```

Exemplo real de entrada/saída está em `data/logs_simulados.json` (6 logs,
3 deles correlacionados ao mesmo IP suspeito `203.0.113.55` — brute force,
exfiltração de dados e acesso indevido a credenciais).

### c) Estratégia de coordenação

**Escolhida: hierárquica/sequencial** (implementada em `Coordinator.executar_varredura`,
em `agents.py`).

Por que não as outras:
- **Centralizada** (um único agente/LLM decide tudo) foi descartada porque
  mistura os papéis de detecção, triagem e resposta em um único prompt,
  dificultando auditoria e violando o princípio de menor privilégio (o mesmo
  agente que "vê" o log também "decide" a contenção).
- **Descentralizada** (agentes negociando entre si, sem uma ordem fixa) foi
  descartada porque o cenário exige rastreabilidade linear: em um incidente
  de segurança real, times de governança precisam reconstruir "quem disse o
  quê e quando" — um fluxo sequencial com log de auditoria cronológico
  atende isso diretamente.

### d) Como garantir confiabilidade, segurança e explicabilidade

| Dimensão | Mecanismo | Onde está no código |
|---|---|---|
| Segurança | 3 guardrails (entrada, saída, retrieval) | `guardrails.py` |
| Confiabilidade | Nenhuma ação real é executada; toda proposta exige aprovação humana | `PROMPT_MITIGADOR`, `render_aprovacao_humana()` em `app.py` |
| Explicabilidade | Log de auditoria cronológico por agente (timestamp, entrada, saída, se foi bloqueado) | `Agente._registrar()`, `ResultadoPipeline.log_auditoria` |

### e) Modelagem visual (para quadro branco / Miro)

Diagrama de blocos (o mesmo do README, pode ser redesenhado à mão ou no Miro):

```
[Logs simulados] → [🔍 Monitor] → [🚨 Alerta] → [🧩 Mitigador] → [✅ Humano]
```

Diagrama de sequência (para quem preferir notação de mensagens), em sintaxe
Mermaid — cole em https://mermaid.live ou em um bloco de código Mermaid do
Miro/Notion para visualizar:

```mermaid
sequenceDiagram
    participant U as Analista/Usuário
    participant M as Agente Monitor
    participant A as Agente Alerta
    participant Mi as Agente Mitigador
    participant H as Comitê de Governança (humano)

    U->>M: instrução + logs simulados
    M->>M: guardrail de ENTRADA
    M->>A: eventos suspeitos + evidências
    A->>A: guardrail de SAÍDA
    A->>Mi: alerta priorizado (nível de risco)
    Mi->>Mi: guardrail de SAÍDA
    Mi->>H: medidas propostas (nunca executadas)
    H-->>Mi: aprova ou rejeita
```

---

## 💻 Implementação Prática — template Agent / Task / Coordinator

A dica técnica do enunciado sugere 3 classes: `Agent`, `Task` e `Coordinator`.
O projeto (`agents.py`) segue o template à risca:

- `Agente` → equivale ao `Agent` sugerido (nome, papel, prompt de sistema, histórico).
- `Task` → tarefa/etapa do pipeline, com campos `descricao` (instrução para o
  agente-alvo), `agente_destino`, `contexto` (saída do agente anterior) e
  `origem` (de onde veio o contexto, para rastreabilidade).
- `Coordinator` → monta os objetos `Task` de cada etapa e os despacha via
  `_executar_tarefa()`, guardando-os em `ResultadoPipeline.tarefas` para auditoria.

Itens da implementação já cobertos:
- ✅ Agentes instanciados com prompts de papel distintos (`criar_agentes()`).
- ✅ Fluxo de mensagens definido (`Coordinator.executar_varredura()`).
- ✅ Cenário de teste com consulta real (logs simulados + instrução padrão,
  editável tanto no `app.py` quanto no `main_cli.py`).
- ✅ Cooperação entre agentes demonstrada (saída de um vira entrada do próximo).

---

## 🎤 5️⃣ Apresentação e Debate (20–30 min)

### a) A arquitetura agentiva (como os agentes interagem)

Use o diagrama de blocos/sequência da seção de Planejamento acima. Destaque:
coordenação hierárquica, sem comunicação lateral, e que cada "salto" entre
agentes passa pelos guardrails de entrada/saída.

### b) O cenário de teste e os resultados obtidos

Cenário de teste: 6 logs simulados, sendo 3 correlacionados ao mesmo IP
(`203.0.113.55`) com indícios de brute force + exfiltração de dados + acesso
indevido a credenciais, e 3 logs benignos (login geograficamente incomum mas
plausível, backup de rotina, login padrão).

Para a apresentação, rode ao vivo (ou cole aqui o resultado de uma execução
prévia):

```
python main_cli.py
```

> 📝 Espaço para colar a saída real da sua execução (Agente Monitor → Agente
> Alerta → Agente Mitigador → decisão do Comitê de Governança) antes de
> apresentar, para não depender de internet/API ao vivo:
>
> _(cole aqui a transcrição do seu `main_cli.py` ou prints do `app.py`)_

### c) Os papéis sociais e éticos de cada agente

| Agente | Papel ético em destaque | Como isso aparece no prompt/código |
|---|---|---|
| 🔍 Agente Monitor | **Imparcialidade** — só reporta o que está nos logs, não infere culpa. | Prompt exige citar evidência (qual log) para cada suspeita; proibido "inventar ameaças". |
| 🚨 Agente Alerta | **Transparência** — traduz risco técnico em linguagem compreensível, sem alarmismo. | Prompt exige explicar o motivo da classificação de risco citando as evidências do Monitor. |
| 🧩 Agente Mitigador | **Responsabilidade limitada / empatia com quem decide** — nunca decide sozinho, sempre devolve a decisão para um humano. | Prompt proíbe execução real e exige a frase fixa de aprovação humana; guardrail de saída bloqueia qualquer comando sugerido. |

### d) Reflexão final: "Como equilibrar autonomia dos agentes e supervisão humana?"

Pontos para o debate (Comitê de Governança de IA em sala):

1. Neste protótipo, a autonomia dos agentes é limitada à **detecção e triagem** —
   a resposta (ação de contenção) é sempre humana. Isso é suficiente para um
   ambiente de produção real, ou times de segurança acabariam ignorando os
   alertas por excesso de proposta sem contexto?
2. Quem é responsável se o Agente Monitor deixar passar um evento suspeito
   (falso negativo)? E se o Agente Alerta superestimar o risco (falso
   positivo) e gerar fadiga de alertas?
3. O guardrail de saída bloqueia comandos de sistema explícitos — mas um
   agente ainda poderia, em teoria, convencer um humano a executar algo
   perigoso usando linguagem persuasiva sem citar um comando literal. Isso
   expõe um limite do guardrail: ele filtra *padrões de texto*, não *intenção*.
4. Como esse mesmo desenho (detecção automática + decisão humana obrigatória)
   se compara com os outros 5 cenários da dinâmica (educação, saúde,
   jornalismo, jurídico, ESG)? Em quais deles a autonomia poderia ser maior,
   e em quais deveria ser ainda mais restrita?
