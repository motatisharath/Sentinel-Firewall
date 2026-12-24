"""
Sentinel Firewall
Local Security Intelligence Engine

This module does NOT use:
- Cloud LLMs
- Gemini
- OpenAI
- External AI APIs

It performs deterministic security analysis using
Sentinel Firewall's own security events.
"""

from datetime import datetime

from backend.security_events import security_events


class SecurityIntelligence:
    """
    Local rule-based security analysis engine.
    """

    # ----------------------------------------------------------
    # Threat configuration
    # ----------------------------------------------------------

    ATTACK_RULES = {
        "PORT_SCAN": {
            "severity": "HIGH",
            "score": 70,
            "title": "Port Scan Detected",
            "explanation": (
                "Sentinel detected activity consistent with "
                "port scanning. This behavior can indicate "
                "network reconnaissance."
            ),
            "recommendation": (
                "Continue monitoring the source and maintain "
                "the temporary firewall block."
            )
        },

        "SYN_FLOOD": {
            "severity": "CRITICAL",
            "score": 90,
            "title": "SYN Flood Detected",
            "explanation": (
                "Sentinel detected excessive SYN connection "
                "activity that may indicate an attempt to "
                "consume network or system resources."
            ),
            "recommendation": (
                "Keep the source temporarily blocked and "
                "monitor for repeated SYN flood activity."
            )
        },

        "EXCESSIVE_CONNECTION_RATE": {
            "severity": "HIGH",
            "score": 75,
            "title": "Excessive Connection Rate",
            "explanation": (
                "Sentinel detected an unusually high rate of "
                "connections from a source."
            ),
            "recommendation": (
                "Monitor the source and maintain temporary "
                "blocking if the behavior continues."
            )
        }
    }

    def __init__(self):
        self.name = "Sentinel Local Security Intelligence"
        self.version = "1.0"

    # ----------------------------------------------------------
    # Engine status
    # ----------------------------------------------------------

    def status(self):
        return {
            "active": True,
            "name": self.name,
            "version": self.version,
            "mode": "LOCAL_RULE_BASED",
            "external_ai": False,
            "llm": False,
            "cloud_api": False
        }

    # ----------------------------------------------------------
    # Get current security data
    # ----------------------------------------------------------

    def _get_security_data(self):
        summary = security_events.summary()
        events = security_events.get_events(50)

        if not isinstance(summary, dict):
            summary = {}

        if not isinstance(events, list):
            events = []

        return summary, events

    # ----------------------------------------------------------
    # Determine threat level
    # ----------------------------------------------------------

    def _calculate_threat_level(self, events):
        if not events:
            return {
                "level": "NORMAL",
                "score": 0
            }

        highest_score = 0

        for event in events:
            attack_type = str(
                event.get("type", "")
            ).upper()

            rule = self.ATTACK_RULES.get(attack_type)

            if rule:
                highest_score = max(
                    highest_score,
                    rule["score"]
                )

        # Multiple active events increase concern.
        if len(events) >= 3:
            highest_score = max(
                highest_score,
                90
            )

        elif len(events) >= 2:
            highest_score = max(
                highest_score,
                80
            )

        if highest_score >= 90:
            level = "CRITICAL"

        elif highest_score >= 70:
            level = "HIGH"

        elif highest_score >= 40:
            level = "MEDIUM"

        else:
            level = "NORMAL"

        return {
            "level": level,
            "score": highest_score
        }

    # ----------------------------------------------------------
    # Attack breakdown
    # ----------------------------------------------------------

    def _attack_breakdown(self, events):
        breakdown = {
            "PORT_SCAN": 0,
            "SYN_FLOOD": 0,
            "EXCESSIVE_CONNECTION_RATE": 0
        }

        for event in events:
            attack_type = str(
                event.get("type", "")
            ).upper()

            if attack_type in breakdown:
                breakdown[attack_type] += 1

        return breakdown

    # ----------------------------------------------------------
    # Analyze individual event
    # ----------------------------------------------------------

    def _analyze_event(self, event):
        attack_type = str(
            event.get("type", "")
        ).upper()

        rule = self.ATTACK_RULES.get(
            attack_type
        )

        if not rule:
            return {
                "type": attack_type or "UNKNOWN",
                "title": "Security Event Detected",
                "severity": "MEDIUM",
                "score": 40,
                "source_ip": event.get("source_ip"),
                "action": event.get("action"),
                "duration": event.get("duration"),
                "explanation": (
                    "A security event was recorded by "
                    "Sentinel Firewall."
                ),
                "recommendation": (
                    "Review the security event and continue "
                    "monitoring the source."
                )
            }

        return {
            "type": attack_type,
            "title": rule["title"],
            "severity": rule["severity"],
            "score": rule["score"],
            "source_ip": event.get("source_ip"),
            "destination_ip": event.get(
                "destination_ip"
            ),
            "destination_port": event.get(
                "destination_port"
            ),
            "action": event.get("action"),
            "duration": event.get("duration"),
            "timestamp": event.get("timestamp"),
            "explanation": rule["explanation"],
            "recommendation": rule["recommendation"]
        }

    # ----------------------------------------------------------
    # Generate recommendations
    # ----------------------------------------------------------

    def _generate_recommendations(
        self,
        events,
        threat_level
    ):
        recommendations = []

        if not events:
            return [
                "No active security threats detected.",
                "Continue monitoring network activity."
            ]

        attack_types = set()

        for event in events:
            attack_types.add(
                str(
                    event.get("type", "")
                ).upper()
            )

        if "PORT_SCAN" in attack_types:
            recommendations.append(
                "Monitor the source IP for repeated "
                "reconnaissance activity."
            )

        if "SYN_FLOOD" in attack_types:
            recommendations.append(
                "Monitor SYN traffic and maintain "
                "temporary blocking for active sources."
            )

        if "EXCESSIVE_CONNECTION_RATE" in attack_types:
            recommendations.append(
                "Monitor connection frequency from "
                "the affected source."
            )

        if threat_level in [
            "HIGH",
            "CRITICAL"
        ]:
            recommendations.append(
                "Review the security event history "
                "for repeated attacks."
            )

        recommendations.append(
            "Verify that firewall mitigation remains active."
        )

        return recommendations

    # ----------------------------------------------------------
    # Main analysis
    # ----------------------------------------------------------

    def analyze(self):
        summary, historical_events = self._get_security_data()

        # Only events within their active temporary-block window
        # should influence the current threat status.
        active_events = security_events.get_active_events()

        threat = self._calculate_threat_level(active_events)
        active_breakdown = self._attack_breakdown(active_events)
        historical_breakdown = self._attack_breakdown(
            historical_events
        )

        # Keep the complete recent history for the event log.
        analyzed_events = [
            self._analyze_event(event)
            for event in historical_events
        ]
        analyzed_events.sort(
            key=lambda item: item.get("score", 0),
            reverse=True
        )

        # Current analysis must never be selected from expired events.
        analyzed_active = [
            self._analyze_event(event)
            for event in active_events
        ]
        analyzed_active.sort(
            key=lambda item: item.get("score", 0),
            reverse=True
        )

        current_analysis = (
            analyzed_active[0] if analyzed_active else None
        )

        recommendations = self._generate_recommendations(
            active_events,
            threat["level"]
        )

        return {
            "success": True,
            "engine": {
                "name": self.name,
                "version": self.version,
                "mode": "LOCAL_RULE_BASED",
                "external_ai": False,
                "llm": False,
                "cloud_api": False
            },
            "timestamp": datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "threat": {
                "level": threat["level"],
                "score": threat["score"]
            },
            "active_events": len(active_events),
            "summary": summary,
            # Dashboard counters now represent active threats.
            "attack_breakdown": active_breakdown,
            # Historical totals remain available separately.
            "historical_attack_breakdown": historical_breakdown,
            "current_analysis": current_analysis,
            # Preserve historical detections in the event log.
            "events": analyzed_events,
            # Explicit list of currently active threat events.
            "active_threats": analyzed_active,
            "recommendations": recommendations
        }


# ----------------------------------------------------------
# Global engine instance
# ----------------------------------------------------------

security_intelligence = SecurityIntelligence()
