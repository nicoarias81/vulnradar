"""Look & feel: UI tokens and components."""

CATEGORY_COLORS = {
    'Watch': '#F59E0B',
    "Unknown": "#94A3B8",
    "Overhyped": "#EF4444",
    "Sleeper": "#EAB308",
    "Earned the hype": "#22C55E",
    "Quiet": "#6B7280",
}

CATEGORY_BLURB = {
    'Watch': 'PoC or high prediction; exploitation in attacks unconfirmed',
    "Unknown": "Insufficient fresh evidence to classify",
    "Overhyped": "Attention with limited exploitation evidence",
    "Sleeper": "Observed exploitation, lower recent attention",
    "Earned the hype": "High hype, confirmed exploitation",
    "Quiet": "Below category thresholds; review exploitation signals",
}

CATEGORY_LABEL = {
    'Watch': 'POC / PREDICTION; ATTACKS UNCONFIRMED',
    "Unknown": "INSUFFICIENT DATA",
    "Overhyped": "ATTENTION WITH LIMITED EVIDENCE",
    "Earned the hype": "HIGH ATTENTION + OBSERVED EXPLOITATION",
    "Sleeper": "OBSERVED EXPLOITATION + LOWER RECENT ATTENTION",
    "Quiet": "BELOW THRESHOLDS",
}

# Reality measures exploitation evidence, not severity. Calling it "overhyped"
# invites reading "no need to patch", which is the opposite of what a low
# reality says: it means exploitation has not been established in these inputs, not that it is
# harmless once they do.
CATEGORY_DETAIL = {
    'Watch': 'Published or corroborated exploit code, or fresh EPSS at or above 70%.',
    "Unknown": "Evidence in this category is missing or stale.",
    "Overhyped": "High attention; exploitation evidence is limited.",
    "Earned the hype": "High recent attention and recorded exploitation coexist.",
    "Sleeper": "Recorded exploitation with lower recent attention.",
    "Quiet": "Below the category thresholds on attention and exploitation.",
}

SEVERITY_COLORS = {
    "CRITICAL": "#EF4444",
    "HIGH": "#FF6B00",
    "MEDIUM": "#EAB308",
    "LOW": "#6B7280",
}

AGENT_COLORS = {
    "sync": "#FF6B00",
    "enrich": "#22D3EE",
    "score": "#A78BFA",
    "alert": "#FB923C",
}
