
"""
SOC Training Lab
Realistic, fictional SOC analyst investigation scenarios.
"""

SCENARIOS = [
    {
        "id": "SOC-001",
        "title": "Repeated Administrator Login Failures",
        "severity": "Medium",
        "alert_type": "Repeated Login Failures",
        "description": (
            "The SIEM detected repeated failed authentication "
            "attempts against an administrator account."
        ),
        "context": (
            "The source is an internal workstation. The "
            "administrator account is used for scheduled "
            "maintenance, but no maintenance is confirmed "
            "during the alert window."
        ),
        "events": [
            {"time": "09:14:02", "source": "WS-104", "account": "admin", "destination": "DC-01", "outcome": "Fail"},
            {"time": "09:14:18", "source": "WS-104", "account": "admin", "destination": "DC-01", "outcome": "Fail"},
            {"time": "09:14:35", "source": "WS-104", "account": "admin", "destination": "DC-01", "outcome": "Fail"},
            {"time": "09:14:51", "source": "WS-104", "account": "admin", "destination": "DC-01", "outcome": "Fail"},
            {"time": "09:15:09", "source": "WS-104", "account": "admin", "destination": "DC-01", "outcome": "Fail"},
        ],
        "questions": {
            "classification": {
                "prompt": "How would you classify this activity?",
                "options": [
                    "Confirmed compromise",
                    "Suspicious authentication activity",
                    "Normal activity",
                ],
                "correct": "Suspicious authentication activity",
                "explanation": (
                    "Repeated failures warrant investigation, "
                    "but do not prove an account was compromised."
                ),
            },
            "action": {
                "prompt": "What is the most appropriate initial response?",
                "options": [
                    "Immediately delete the administrator account",
                    "Verify maintenance activity and investigate the source",
                    "Ignore the alert",
                ],
                "correct": "Verify maintenance activity and investigate the source",
                "explanation": (
                    "Validate legitimate activity and gather evidence "
                    "before taking disruptive action."
                ),
            },
        },
    },
    {
        "id": "SOC-002",
        "title": "Password Spraying Against Multiple Accounts",
        "severity": "High",
        "alert_type": "Password Spraying",
        "description": (
            "A single workstation generated failed login attempts "
            "against multiple distinct user accounts."
        ),
        "context": (
            "The workstation is not assigned to the affected users. "
            "The attempts occurred within two minutes."
        ),
        "events": [
            {"time": "11:02:01", "source": "WS-220", "account": "alice", "destination": "DC-02", "outcome": "Fail"},
            {"time": "11:02:21", "source": "WS-220", "account": "bob", "destination": "DC-02", "outcome": "Fail"},
            {"time": "11:02:42", "source": "WS-220", "account": "charlie", "destination": "DC-02", "outcome": "Fail"},
            {"time": "11:03:05", "source": "WS-220", "account": "diana", "destination": "DC-02", "outcome": "Fail"},
            {"time": "11:03:27", "source": "WS-220", "account": "ethan", "destination": "DC-02", "outcome": "Fail"},
        ],
        "questions": {
            "classification": {
                "prompt": "What is the strongest interpretation of this pattern?",
                "options": [
                    "Likely password spraying",
                    "Normal single-user login activity",
                    "Confirmed data exfiltration",
                ],
                "correct": "Likely password spraying",
                "explanation": (
                    "One source attempting logins across several "
                    "accounts is consistent with password spraying."
                ),
            },
            "action": {
                "prompt": "What should you recommend?",
                "options": [
                    "Escalate and investigate the source and affected accounts",
                    "Delete all affected user accounts",
                    "Close the alert without investigation",
                ],
                "correct": "Escalate and investigate the source and affected accounts",
                "explanation": (
                    "The pattern warrants escalation and additional "
                    "investigation. Containment should follow policy "
                    "and evidence."
                ),
            },
        },
    },
    {
        "id": "SOC-003",
        "title": "Successful Login After Multiple Failures",
        "severity": "High",
        "alert_type": "Failures Followed by Success",
        "description": (
            "A user account successfully authenticated shortly "
            "after several failed login attempts."
        ),
        "context": (
            "The account belongs to a finance employee. The "
            "source workstation is not their usual device. "
            "The successful login has not been verified."
        ),
        "events": [
            {"time": "14:30:05", "source": "WS-311", "account": "finance_user", "destination": "APP-01", "outcome": "Fail"},
            {"time": "14:30:32", "source": "WS-311", "account": "finance_user", "destination": "APP-01", "outcome": "Fail"},
            {"time": "14:30:58", "source": "WS-311", "account": "finance_user", "destination": "APP-01", "outcome": "Fail"},
            {"time": "14:31:24", "source": "WS-311", "account": "finance_user", "destination": "APP-01", "outcome": "Success"},
        ],
        "questions": {
            "classification": {
                "prompt": "What should the analyst conclude?",
                "options": [
                    "The account is definitely compromised",
                    "Potential account compromise requiring verification",
                    "The login is automatically safe because it succeeded",
                ],
                "correct": "Potential account compromise requiring verification",
                "explanation": (
                    "The unusual device and authentication sequence "
                    "raise concern, but compromise is not yet confirmed."
                ),
            },
            "action": {
                "prompt": "What is the most appropriate response?",
                "options": [
                    "Verify the login with the user and escalate for session review",
                    "Ignore the successful login",
                    "Permanently delete the finance account",
                ],
                "correct": "Verify the login with the user and escalate for session review",
                "explanation": (
                    "Confirm whether the login was authorized, "
                    "review session activity, and follow incident "
                    "response procedures."
                ),
            },
        },
    },
]


def get_scenarios():
    """Return all available training scenarios."""
    return SCENARIOS


def get_scenario(scenario_id):
    """Find a scenario by its unique ID."""
    for scenario in SCENARIOS:
        if scenario["id"] == scenario_id:
            return scenario
    return None


def evaluate_investigation(scenario_id, answers):
    """
    Evaluate an analyst's classification and response decisions.

    The score reflects decisions in this training exercise,
    not a real-world SOC competency certification.
    """
    scenario = get_scenario(scenario_id)

    if scenario is None:
        raise ValueError("Unknown training scenario.")

    results = []
    correct_count = 0

    for question_id, question in scenario["questions"].items():
        selected = answers.get(question_id)
        is_correct = selected == question["correct"]

        if is_correct:
            correct_count += 1

        results.append({
            "question": question["prompt"],
            "selected": selected,
            "correct": question["correct"],
            "is_correct": is_correct,
            "explanation": question["explanation"],
        })

    total_questions = len(scenario["questions"])

    return {
        "scenario_id": scenario_id,
        "correct": correct_count,
        "total": total_questions,
        "score": round(
            100 * correct_count / total_questions
        ),
        "results": results,
    }
