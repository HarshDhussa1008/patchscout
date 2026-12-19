"""Send the summary by SMTP (HTML body, Markdown text fallback, JSON/CSV attached)."""

from __future__ import annotations

import mimetypes
import os
import smtplib
import ssl
from email.message import EmailMessage
from typing import Any, Dict, Iterable

from patchscout.report import headline, to_html, to_markdown


def build_message(summary: Dict[str, Any], cfg: Dict[str, Any], attachments: Iterable[str] = ()) -> EmailMessage:
    to = cfg.get("to") or []
    if isinstance(to, str):
        to = [t.strip() for t in to.split(",") if t.strip()]
    if not to or not cfg.get("from"):
        raise ValueError("email.from and email.to must be configured")
    msg = EmailMessage()
    msg["Subject"] = f"{cfg.get('subject_prefix', '[PatchScout]')} {headline(summary)}".strip()
    msg["From"] = cfg["from"]
    msg["To"] = ", ".join(to)
    msg.set_content(to_markdown(summary))
    msg.add_alternative(to_html(summary), subtype="html")
    for path in attachments:
        ctype, _ = mimetypes.guess_type(path)
        maintype, subtype = (ctype or "application/octet-stream").split("/", 1)
        with open(path, "rb") as fh:
            msg.add_attachment(fh.read(), maintype=maintype, subtype=subtype, filename=os.path.basename(path))
    return msg


def send(summary: Dict[str, Any], cfg: Dict[str, Any], attachments: Iterable[str] = (), ca_bundle: str = "") -> None:
    msg = build_message(summary, cfg, attachments)
    ctx = ssl.create_default_context(cafile=ca_bundle or None)
    host, port = cfg["smtp_host"], int(cfg.get("smtp_port", 587))
    if not host:
        raise ValueError("email.smtp_host must be configured")
    if cfg.get("use_ssl"):
        server = smtplib.SMTP_SSL(host, port, context=ctx, timeout=60)
    else:
        server = smtplib.SMTP(host, port, timeout=60)
    with server:
        if cfg.get("starttls", True) and not cfg.get("use_ssl"):
            server.starttls(context=ctx)
        if cfg.get("username"):
            server.login(cfg["username"], cfg.get("password", ""))
        server.send_message(msg)
