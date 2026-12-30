"""
Attribute-Based Access Control (ABAC) Policy Engine
Course: Distributed Systems - Lab 10: Security Mechanisms

Evaluates access requests dynamically based on:
- Subject attributes: Role, Clearance, Department, ID
- Action: 'multicast', 'publish', 'subscribe'
- Resource attributes: Topic, Classification, MinimumClearance
- Environment attributes: Time (Operational Hours), IP
"""

from datetime import datetime
import config

class ABACPolicyEngine:
    def __init__(self,
                 allowed_roles=None,
                 start_time=None,
                 end_time=None,
                 clearance_levels=None):
        self.allowed_roles = allowed_roles or config.ALLOWED_ROLES_FOR_MULTICAST
        self.start_time = start_time or config.OPERATIONAL_HOURS_START
        self.end_time = end_time or config.OPERATIONAL_HOURS_END
        self.clearance_levels = clearance_levels or config.CLEARANCE_LEVELS

    def is_time_in_range(self, time_str: str) -> bool:
        """Check if time_str ('HH:MM') is within [start_time, end_time]."""
        try:
            t = datetime.strptime(time_str, "%H:%M").time()
            t_start = datetime.strptime(self.start_time, "%H:%M").time()
            t_end = datetime.strptime(self.end_time, "%H:%M").time()
            return t_start <= t <= t_end
        except Exception:
            return False

    def evaluate(self,
                 subject: dict,
                 action: str,
                 resource: dict = None,
                 environment: dict = None) -> tuple[bool, str]:
        """
        Evaluate an access control request using ABAC policy rules.
        Returns (is_allowed: bool, reason: str).
        """
        resource = resource or {}
        environment = environment or {}

        subject_id = subject.get("id", "UNKNOWN_SUBJECT")
        role = subject.get("role", "Guest")
        user_clearance = subject.get("clearance", "Public")
        action_name = action.lower()

        # Rule 1: Action Authorization & Subject Role Check
        if action_name in ["multicast", "publish"]:
            if role not in self.allowed_roles:
                return (
                    False,
                    f"DENIED: Role '{role}' of subject '{subject_id}' is not authorized to multicast. "
                    f"Required roles: {self.allowed_roles}."
                )
        else:
            return (
                False,
                f"DENIED: Action '{action_name}' is not permitted by ABAC policy."
            )

        # Rule 2: Environment Time Attribute Check (Slide 38: Time >= 08:00 AND Time <= 18:00)
        curr_time = environment.get("time")
        if not curr_time:
            curr_time = datetime.now().strftime("%H:%M")

        if not self.is_time_in_range(curr_time):
            return (
                False,
                f"DENIED: Request time '{curr_time}' is outside permitted operational hours "
                f"({self.start_time} - {self.end_time})."
            )

        # Rule 3: Clearance vs Resource Classification
        req_class = resource.get("classification", "Public")
        user_lvl = self.clearance_levels.get(user_clearance, 1)
        req_lvl = self.clearance_levels.get(req_class, 1)
        if user_lvl < req_lvl:
            return (
                False,
                f"DENIED: Subject clearance '{user_clearance}' (level {user_lvl}) is lower than "
                f"resource classification '{req_class}' (level {req_lvl})."
            )

        # All rules PASSED
        return True, "Policy Evaluation PASSED -> Multicast Delivered."

