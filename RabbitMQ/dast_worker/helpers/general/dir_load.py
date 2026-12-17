from __future__ import annotations

import os
import re

from langchain_community.docstore.document import Document
from langchain_community.document_loaders import DirectoryLoader, TextLoader
from rich.console import Console

console = Console(markup=False)

_NUCLEI_INDEX_HEADER_RE = re.compile(
    r"^\s*\|\s*hostname\s*/\s*ip\s*\|\s*finding\s*\|\s*severity\s*\|",
    re.IGNORECASE,
)


def _is_nuclei_index_doc(doc: Document) -> bool:
    """Return True for Nuclei's generated summary index.md or header-only index tables.

    ``nuclei -me <dir>`` always emits an ``index.md`` summary table (even when zero
    templates matched). Feeding that table to downstream LLM analyzers causes false
    positives about "Hostname/IP | Finding | Severity" tables on the target site.
    """
    source = str((doc.metadata or {}).get("source") or "")
    if os.path.basename(source).lower() == "index.md":
        return True
    lines = [line.strip() for line in (doc.page_content or "").splitlines() if line.strip()]
    if not lines:
        return True
    if _NUCLEI_INDEX_HEADER_RE.match(lines[0]):
        # Pure markdown header + separator (or summary index file)
        data_rows = [
            ln for ln in lines[1:]
            if not re.fullmatch(r"[\|\-:\s]+", ln)
        ]
        if not data_rows:
            return True
    return False


def load_dir_to_documents(dir_path: str) -> list[Document]:
    loader = DirectoryLoader(f"{dir_path}/", glob="**/*.md", loader_cls=TextLoader, show_progress=True)
    raw_documents = loader.load()
    documents = [doc for doc in raw_documents if not _is_nuclei_index_doc(doc)]

    skipped = len(raw_documents) - len(documents)
    if skipped:
        console.print(
            f"Filtered {skipped} Nuclei index/empty markdown file(s); kept {len(documents)} document(s)",
            style="dim yellow",
        )
    else:
        console.print(f"Number of Documents: {len(documents)}", style="bold green")

    return documents


if __name__ == "__main__":
    load_dir_to_documents("markdown_output")
