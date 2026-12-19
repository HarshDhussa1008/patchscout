"""Post the summary to Microsoft Teams.

Microsoft retired Office 365 "Incoming Webhook" connectors; the supported
replacement is a Workflows (Power Automate) flow using the template
"Post to a channel when a webhook request is received". Its URL accepts the
Adaptive Card message payload built by report.to_teams_card().
"""

from __future__ import annotations

from typing import Any, Dict

from patchscout.http import HttpClient
from patchscout.report import to_teams_card


def send(summary: Dict[str, Any], webhook_url: str, http: HttpClient) -> None:
    if not webhook_url:
        raise ValueError("Teams webhook URL is not configured (PATCHSCOUT_TEAMS_WEBHOOK)")
    http.post_json(webhook_url, to_teams_card(summary))
