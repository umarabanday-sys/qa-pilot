# qa_pilot/graph.py
import os
import sqlite3
from pathlib import Path

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, StateGraph

from qa_pilot.state import QAState
from qa_pilot.agents import (
    test_architect_node,
    synthetic_data_node,
    unit_runner_node,
    api_prober_node,
    ui_explorer_node,
    triage_synthesizer_node,
)

def route_ui_healing(state: QAState) -> str:
    """Retry selector healing, then require review when HITL is enabled."""
    if state["ui_status"].startswith(("PASSED", "FAILED")):
        return "hitl_gate" if state.get("needs_hitl", True) else "triage"
    if state.get("ui_retry_count", 0) < 3:
        return "retry_ui"
    return "hitl_gate" if state.get("needs_hitl", True) else "triage"


def hitl_gate_node(state: QAState) -> dict:
    return {}


def route_after_hitl(state: QAState) -> str:
    return "triage" if state.get("hitl_approved", False) else "rejected"


def reject_run_node(state: QAState) -> dict:
    return {
        "audit_status": "rejected",
        "triage_completed": False,
        "regression_script": "",
        "logs": ["Audit rejected; triage and regression generation skipped."],
    }

def build_qa_pilot_graph(
    checkpoint_db_path: str | Path | None = None,
):
    workflow = StateGraph(QAState)

    # Register all 6 specialized agents
    workflow.add_node("architect", test_architect_node)
    workflow.add_node("synthetic_data", synthetic_data_node)
    workflow.add_node("unit_runner", unit_runner_node)
    workflow.add_node("api_prober", api_prober_node)
    workflow.add_node("ui_explorer", ui_explorer_node)
    workflow.add_node("hitl_gate", hitl_gate_node)
    workflow.add_node("rejected", reject_run_node)
    workflow.add_node("triage", triage_synthesizer_node)

    # Sequential execution across Data, Unit, API, and UI layers
    workflow.set_entry_point("architect")
    workflow.add_edge("architect", "synthetic_data")
    workflow.add_edge("synthetic_data", "unit_runner")
    workflow.add_edge("unit_runner", "api_prober")
    workflow.add_edge("api_prober", "ui_explorer")

    # Cyclic Self-Healing UI Feedback Loop
    workflow.add_conditional_edges(
        "ui_explorer",
        route_ui_healing,
        {
            "retry_ui": "ui_explorer",
            "hitl_gate": "hitl_gate",
            "triage": "triage",
        },
    )

    workflow.add_conditional_edges(
        "hitl_gate",
        route_after_hitl,
        {
            "triage": "triage",
            "rejected": "rejected",
        },
    )
    workflow.add_edge("rejected", END)
    workflow.add_edge("triage", END)

    db_path = Path(
        checkpoint_db_path
        or os.getenv("CHECKPOINT_DB_PATH", "data/checkpoints.sqlite")
    )
    db_path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(db_path), check_same_thread=False)
    checkpointer = SqliteSaver(connection)
    checkpointer.setup()

    return workflow.compile(
        checkpointer=checkpointer,
        interrupt_before=["hitl_gate"],
    )


# Alias expected by backend/main.py and tests/test_graph.py
build_graph = build_qa_pilot_graph