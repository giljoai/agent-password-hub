"""Minimal, safe Markdown renderer for the packaged offline Help page.

The Help source is a fixed, code-owned file in this package. This renderer
exists so the page can be composed from that file without adding a Markdown
dependency, a build step or any executed markup:

- every character of the source is HTML-escaped before any formatting is
  applied, so markup inside the source can never execute;
- the supported syntax is deliberately small: headings, paragraphs, ordered
  and unordered lists, fenced blocks, inline code, bold, italic and links
  whose target is a fragment on this page (``#anchor`` only — scheme, ``//``,
  backslashes and control characters never form a link, so the page can
  never link off the hub);
- a fenced block tagged ``prompt`` renders as a copyable agent-instruction
  block wired to the shared clipboard handler; any other fenced block is a
  plain example without a copy button, so real shell commands are never
  offered as one-click copies;
- HTML comments in the source are skipped, not rendered;
- no images, no raw HTML, no external assets, no dynamic URLs.

Not a general Markdown engine: nesting, tables, blockquotes and reference
links are intentionally unsupported and render as plain text.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass

_PROMPT_BUTTON = (
    '<span class="copy-pair"><button type="button" class="btn btn-secondary btn-sm help-copy" '
    'data-copy-target="#{target}"><span class="mdi mdi-content-copy" aria-hidden="true"></span>'
    "Copy instructions</button>"
    '<button type="button" class="btn-inspect" data-inspect="#{target}" '
    'data-inspect-title="Instructions" aria-label="Inspect prompt" title="Inspect prompt">'
    '<span class="mdi mdi-eye-outline" aria-hidden="true"></span></button></span>'
)
_HEADING_TAGS = {1: "h2", 2: "h3", 3: "h4"}
_FIXED_ID = re.compile(r"\s*\{#([a-z0-9][a-z0-9-]*)\}$")
# Fragments only: a fixed safe charset, no slashes, backslashes or whitespace.
_FRAGMENT_TARGET = re.compile(r"^[A-Za-z0-9._~-]+$")


@dataclass(frozen=True)
class HelpHeading:
    """One heading of the rendered Help, for the page table of contents."""

    id: str
    title: str
    level: int


def _slug(title: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    return slug or "section"


def _inline(escaped: str) -> str:
    """Apply the small inline syntax to an already-escaped text fragment."""

    def _link(match: re.Match[str]) -> str:
        target = match.group(2)
        if target.startswith("#") and _FRAGMENT_TARGET.fullmatch(target[1:]):
            return f'<a href="{target}">{match.group(1)}</a>'
        return match.group(1)

    value = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
    value = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", value)
    value = re.sub(r"\*([^*]+)\*", r"<em>\1</em>", value)
    return re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", _link, value)


def _emit_block(parts: list[str], lines: list[str], copyable: bool, count: int) -> int:
    """Emit one fenced block; copyable blocks carry the shared copy handler.

    Returns the copy-block count after this block: advanced only when a
    copyable block was emitted, so the rendered ``help-prompt-1..N`` ids
    stay contiguous.
    """
    body = html.escape("\n".join(lines))
    if copyable:
        target = f"help-prompt-{count + 1}"
        parts.append(
            f'<div class="help-copy-block"><pre id="{target}" class="mono-value">'
            f"<code>{body}</code></pre>{_PROMPT_BUTTON.format(target=target)}</div>"
        )
        return count + 1
    parts.append(f'<pre class="mono-value"><code>{body}</code></pre>')
    return count


def render_help(source: str) -> tuple[str, list[HelpHeading]]:
    """Render the packaged Help Markdown into safe HTML and TOC entries."""
    parts: list[str] = []
    toc: list[HelpHeading] = []
    seen_ids: set[str] = set()
    paragraph: list[str] = []
    list_items: list[str] = []
    list_kind = ""
    code_lines: list[str] = []
    code_open = False
    code_copyable = False
    prompt_count = 0
    comment_open = False

    def flush_paragraph() -> None:
        nonlocal paragraph
        if paragraph:
            parts.append(f"<p>{_inline(' '.join(paragraph))}</p>")
            paragraph = []

    def flush_list() -> None:
        nonlocal list_items, list_kind
        if list_items:
            tag = "ol" if list_kind == "ol" else "ul"
            items = "".join(f"<li>{_inline(item)}</li>" for item in list_items)
            parts.append(f"<{tag}>{items}</{tag}>")
        list_items = []
        list_kind = ""

    def flush_blocks() -> None:
        flush_paragraph()
        flush_list()

    for raw_line in source.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if code_open:
            if raw_line.startswith("```"):
                prompt_count = _emit_block(parts, code_lines, code_copyable, prompt_count)
                code_lines = []
                code_open = False
            else:
                # Preserve the line exactly: code and prompt text keep their
                # trailing whitespace, and a comment-shaped line inside a
                # block is copied literally.
                code_lines.append(raw_line)
            continue
        line = raw_line.rstrip()
        if comment_open:
            if "-->" in line:
                comment_open = False
            continue
        if line.lstrip().startswith("<!--"):
            flush_blocks()
            if "-->" not in line:
                comment_open = True
            continue
        if line.startswith("```"):
            flush_blocks()
            code_open = True
            code_copyable = line[3:].strip() == "prompt"
            continue
        if not line.strip():
            flush_blocks()
            continue
        heading = re.match(r"^(#{1,3})\s+(.*)$", line)
        if heading:
            flush_blocks()
            level = len(heading.group(1))
            title = heading.group(2).strip()
            # "# Plain title {#old-id}" keeps an older link name working.
            fixed = _FIXED_ID.search(title)
            if fixed:
                title = title[: fixed.start()].rstrip()
                slug = fixed.group(1)
            else:
                slug = _slug(title)
            while slug in seen_ids:
                slug += "-x"
            seen_ids.add(slug)
            toc.append(HelpHeading(id=slug, title=title, level=level))
            tag = _HEADING_TAGS[level]
            parts.append(f'<{tag} id="{slug}">{_inline(html.escape(title))}</{tag}>')
            continue
        if re.fullmatch(r"-{3,}", line.strip()):
            flush_blocks()
            parts.append("<hr>")
            continue
        item = re.match(r"^-\s+(.*)$", line)
        if item:
            flush_paragraph()
            if list_kind == "ol":
                flush_list()
            list_kind = "ul"
            list_items.append(html.escape(item.group(1).strip()))
            continue
        ordered = re.match(r"^\d+\.\s+(.*)$", line)
        if ordered:
            flush_paragraph()
            if list_kind == "ul":
                flush_list()
            list_kind = "ol"
            list_items.append(html.escape(ordered.group(1).strip()))
            continue
        if list_items and line.startswith(("  ", "\t")):
            list_items[-1] += " " + html.escape(line.strip())
            continue
        flush_list()
        paragraph.append(html.escape(line.strip()))

    flush_blocks()
    if code_open:
        # An unterminated fence still renders as a block: the source is
        # code-owned, but the page must never depend on it being complete.
        prompt_count = _emit_block(parts, code_lines, code_copyable, prompt_count)
    return "".join(parts), toc
