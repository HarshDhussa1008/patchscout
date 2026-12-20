"""A tiny identity index with the same shape as the real one."""

from patchscout.identity import IdentityIndex

DATA = {
    "generated": "2026-12-01T00:00:00+00:00",
    "winget": [
        # id, name, publisher, latest, latest_display_version, display_names, display_publishers, product_codes
        ["Google.Chrome", "Google Chrome", "Google LLC", "131.0.6778.205", "", [], [], ["Google Chrome", "{CHROME-MSI-1}"]],
        ["Google.Chrome.Beta", "Google Chrome Beta", "Google LLC", "132.0", "", ["Google Chrome"], [], []],
        ["7zip.7zip", "7-Zip", "Igor Pavlov", "24.09", "24.09", ["7-Zip 24.09 (x64)"], [], ["7-Zip"]],
        ["Acme.WidgetStudio", "Widget Studio", "Acme Inc.", "3.0.0", "", [], [], []],
        ["Other.Notepad", "Notepad", "Other Corp", "1.0", "", [], [], []],
        ["Microsoft.VisualStudioCode", "Microsoft Visual Studio Code", "Microsoft Corporation", "1.96.2", "", [], [], []],
        ["Anthropic.Claude", "Claude", "Anthropic", "19.28495.1", "", [], [], ["AnthropicClaude"]],
        ["Zoom.Zoom", "Zoom Workplace", "Zoom", "6.3.5.6065", "", [], [], ["ZoomUMX"]],
    ],
    "winget_family_names": {"claude_pzs8sxrjxfjjc": "Anthropic.Claude"},
    "casks": [
        # token, name, latest, apps, bundle_ids
        ["slack", "Slack", "4.41.105", ["Slack"], ["com.tinyspeck.slackmacgap"]],
        ["zoom", "Zoom", "6.3.5.6065", [], ["us.zoom.xos"]],
        ["google-chrome", "Google Chrome", "131.0.6778.205", ["Google Chrome"], ["com.google.Chrome"]],
    ],
}


def fake_index():
    return IdentityIndex(DATA)
