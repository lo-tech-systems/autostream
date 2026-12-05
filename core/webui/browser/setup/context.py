#!/usr/bin/env python3
"""webui/browser/setup/context.py

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.

The Setup page's card registry and shared pieces: the per-request context, the card
record and its list, the list rows and panel shells, and the page headers.
"""

from __future__ import annotations

import html
from dataclasses import dataclass
from typing import Callable, Optional

from webui.session_state import WebUIState


# -----------------------------------------------------------------------------
# Setup card registry.
#
# ``SetupCtx`` bundles the per-request state every card's summary/detail
# renderer needs -- the same values ``send_setup_page()`` used to compute
# as inline locals before this split. It is built once per request by
# ``page._setup_build_ctx()``: ``send_setup_page()`` uses it to render every
# card's *summary* row (cheap: no detail-panel HTML is built), and the
# lazy per-card fetch route (``handle_setup_card_get()``) uses a freshly
# built one to render a single card's *detail* panel HTML on demand.
#
# The initial /setup response does not inline all nine detail panels
# (only their collapsed summary rows + an empty per-panel body
# placeholder); opening a card fetches `GET /api/setup/card/<key>` the
# first time, caching the result client-side thereafter. Every card's
# field-level auto-save endpoints are unchanged -- only how the detail
# markup itself reaches the browser changes.
# -----------------------------------------------------------------------------


@dataclass
class SetupCtx:
    """Shared, per-request context for the Setup page's card registry."""

    handler: object
    state: WebUIState
    auth: object
    parsed: object
    monitor_devices: list
    bt_enabled: bool
    bt_status: Optional[dict]
    bt_paired: bool
    bt_services_on: bool
    bt_onboard_on: bool
    bt_onboard_refused: Optional[str]
    bt_buffer_ms: int
    bt_always_discoverable: bool
    bt_paired_row_text: str
    bt_memory_note: str
    sd_health: dict
    current_hostname: str
    factory_reset: dict
    dial_cards_html: str
    dials_summary: str


@dataclass(frozen=True)
class Card:
    """One row of the Setup page's card registry.

    ``render_summary``/``render_detail`` both take a ``SetupCtx`` and
    return HTML fragments: the collapsed list-row's sub-text, and the
    detail panel's body (fetched lazily -- see module docstring above)
    respectively. ``detail_header`` is the title passed to
    ``_setup_detail_header()`` for the detail panel's heading; ``None``
    means the card's own detail HTML supplies its own heading (only
    Factory Reset does this today). ``present`` says whether the card
    exists on this appliance at all (``None``: always); an absent card has
    no row, no panel and no detail.
    """

    key: str
    title: str
    render_summary: Callable[[SetupCtx], str]
    render_detail: Callable[[SetupCtx], str]
    detail_header: Optional[str] = None
    present: Optional[Callable[[SetupCtx], bool]] = None

    def is_present(self, ctx: SetupCtx) -> bool:
        return self.present is None or bool(self.present(ctx))


CARDS: list = []


def register_card(
    key: str,
    title: str,
    render_summary: Callable[[SetupCtx], str],
    render_detail: Callable[[SetupCtx], str],
    detail_header: Optional[str] = None,
    present: Optional[Callable[[SetupCtx], bool]] = None,
) -> None:
    CARDS.append(
        Card(
            key=key,
            title=title,
            render_summary=render_summary,
            render_detail=render_detail,
            detail_header=detail_header,
            present=present,
        )
    )


def present_cards(ctx: SetupCtx) -> list:
    """The registered cards that exist on this appliance, in page order."""
    return [card for card in CARDS if card.is_present(ctx)]


def _setup_list_row_html(card: Card, summary_html: str) -> str:
    return f"""
      <div class="setup-list-card" onclick="openPanel('{card.key}')">
        <div class="setup-list-card-body">
          <span class="setup-list-card-title">{html.escape(card.title)}</span>
          <span class="setup-list-card-sub" id="{card.key}-card-sub">{summary_html}</span>
        </div>
        <span class="setup-list-chevron">&rsaquo;</span>
      </div>"""


def _setup_panel_shell_html(card: Card) -> str:
    header = _setup_detail_header(card.detail_header) if card.detail_header else ""
    return f"""
      <div class="setup-detail-panel" id="panel-{card.key}">
        <div class="setup-detail-back">
          <button type="button" class="pill-btn small" onclick="closePanel()">&larr; Back</button>
        </div>
        {header}
        <div class="setup-detail-panel-body" id="panel-body-{card.key}"></div>
      </div>"""


# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------

def _setup_page_header(title: str) -> str:
    return (
        "<div class='eq-page-header'>"
        "<div style='display:flex;align-items:center;gap:0.5rem;'>"
        f"<h1>{html.escape(title)}</h1>"
        "</div>"
        "</div>"
    )


def _setup_detail_header(title: str) -> str:
    return _setup_page_header(title)
