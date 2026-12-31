"""Splitting knowledge documents into searchable parts."""

import re

MAX_CHUNK = 1200


def split_text(text: str, limit: int = MAX_CHUNK) -> list[str]:
    """Parts of at most `limit` characters, cut between paragraphs where possible.

    Parts do not overlap: joined with an empty line they show the document again.
    """
    chunks: list[str] = []
    current = ""
    for paragraph in re.split(r"\n\s*\n", text.replace("\r\n", "\n")):
        paragraph = paragraph.strip()
        while paragraph:
            if len(paragraph) > limit:
                cut = max(paragraph.rfind(mark, 0, limit) for mark in ("\n", ". ", "؟ ", " ")) + 1
                piece, paragraph = paragraph[: cut or limit].strip(), paragraph[cut or limit :].strip()
            else:
                piece, paragraph = paragraph, ""
            if not piece:
                continue
            if current and len(current) + len(piece) + 2 > limit:
                chunks.append(current)
                current = piece
            else:
                current = f"{current}\n\n{piece}" if current else piece
    return [*chunks, current] if current else chunks
