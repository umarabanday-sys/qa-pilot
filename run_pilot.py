# run_pilot.py
from dotenv import load_dotenv
from qa_pilot.graph import build_qa_pilot_graph

load_dotenv()

def main():
    app = build_qa_pilot_graph()
    config = {"configurable": {"thread_id": "capstone-demo-01"}}

    initial_state = {
        "target_url": "http://127.0.0.1:8000",
        "csv_path": "target_app/sample_users.csv",
        "data_findings": [],
        "compliance_breaches": [],
        "api_findings": [],
        "healed_selectors": {},
    }

    print("🚀 Launching QA-Pilot Multi-Agent Execution...")
    for event in app.stream(initial_state, config=config):
        for node_name, output in event.items():
            print(f"\n--- [{node_name.upper()}] ---")
            print(output)

    # Graph pauses automatically at HITL interrupt_before=["triage"]
    snapshot = app.get_state(config)
    print("\n⚠️  HITL GATE TRIGGERED: Compliance & Defect Findings Ready for Review:")
    print("Compliance Breaches:", snapshot.values.get("compliance_breaches"))
    print("Healed Selectors:", snapshot.values.get("healed_selectors"))
    print("Isolated API Crash Field:", snapshot.values.get("isolated_crash_field"))

    approval = input("\nApprove cross-layer triage and export Pytest regression suite? (y/n): ")
    approved = approval.strip().lower() == "y"
    app.update_state(config, {"hitl_approved": approved})

    # Resume so the graph records either the approval or rejection decision.
    for event in app.stream(None, config=config):
        for node_name, output in event.items():
            if output.get("regression_script"):
                with open("test_regression_generated.py", "w", encoding="utf-8") as f:
                    f.write(output["regression_script"])
                print("\n✅ Exported standalone regression tests to 'test_regression_generated.py'")
    if not approved:
        print("\n❌ Audit rejected; triage and regression generation skipped.")

if __name__ == "__main__":
    main()