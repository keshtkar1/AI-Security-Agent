"""Registry: load and validate the BIS indicator catalog.

The catalog (bis_catalog.json) is generated from the official BIS
Security Target document (BIS_REQ_MO775_Web_R1.05.01.docx). When the
document is revised, only this JSON file changes; no code changes.
"""

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List

logger = logging.getLogger(__name__)

CATALOG_PATH = Path(__file__).resolve().parent / "bis_catalog.json"


@dataclass(frozen=True)
class BisIndicator:
    """A single security indicator from the BIS Security Target."""

    row: int
    id: str
    cls: str
    class_fa: str
    class_en: str
    family: str
    description: str


def load_catalog(path: Path = None) -> Dict:
    """Load the indicator catalog JSON and validate its shape."""

    catalog_path = Path(path) if path else CATALOG_PATH
    with open(catalog_path, encoding="utf-8") as handle:
        catalog = json.load(handle)

    indicators = catalog.get("indicators")
    if not isinstance(indicators, list) or not indicators:
        raise ValueError(
            "BIS catalog has no indicators: %s" % catalog_path
        )

    seen_ids = set()
    for item in indicators:
        ind_id = item.get("id")
        if not ind_id:
            raise ValueError("BIS catalog indicator without id")
        if ind_id in seen_ids:
            raise ValueError("Duplicate BIS indicator id: %s" % ind_id)
        seen_ids.add(ind_id)
        if not item.get("class"):
            raise ValueError(
                "BIS indicator without class: %s" % ind_id
            )
        if not item.get("description"):
            raise ValueError(
                "BIS indicator without description: %s" % ind_id
            )

    logger.info(
        "BIS catalog loaded: %s indicators, %s classes",
        len(indicators),
        len(catalog.get("classes", {})),
    )
    return catalog


def indicator_list(catalog: Dict) -> List[BisIndicator]:
    """Convert catalog JSON entries into BisIndicator dataclasses."""

    indicators = []
    for item in catalog["indicators"]:
        indicators.append(
            BisIndicator(
                row=int(item["row"]),
                id=item["id"],
                cls=item["class"],
                class_fa=item.get("class_fa", ""),
                class_en=item.get("class_en", ""),
                family=item.get("family", ""),
                description=item["description"],
            )
        )
    return indicators
