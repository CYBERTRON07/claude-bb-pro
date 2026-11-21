"""Preliminary VRT mapping; verify against current Bugcrowd taxonomy and program rules."""
VRT = {
    "headers": {"category": "Security Misconfiguration", "priority": "Informational"},
    "cookies": {"category": "Session Management", "priority": "Needs validation"},
    "cors": {"category": "Server Security Misconfiguration", "priority": "Needs validation"},
    "reflection": {"category": "Cross-Site Scripting", "priority": "Needs validation"},
    "forms": {"category": "Transport Security", "priority": "Needs validation"},
}
