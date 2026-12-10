"""Cryptographically secure password, passphrase, and API secret generator."""

from __future__ import annotations

import math
import os
import secrets
import string
from typing import Any, Dict, List, Optional, Sequence

from tde.ui import TdeError


_AMBIGUOUS = set("0O1lI|`'\"")
_SYMBOLS = "!@#$%^&*()-_=+[]{}:;,.?/~"

# 512 concise, unambiguous lowercase English words (9.0 bits/word)
_BUILTIN_WORDS: Sequence[str] = (
    "acorn", "adobe", "agate", "amber", "anchor", "angel", "anvil", "apex",
    "apple", "apron", "arbor", "arch", "arena", "argon", "armor", "arrow",
    "ash", "aspen", "atlas", "atom", "attic", "audio", "aura", "autumn",
    "azure", "bacon", "badge", "bagel", "baker", "bamboo", "banjo", "barge",
    "bark", "barn", "basalt", "basin", "basket", "beacon", "beam", "bear",
    "beaver", "beech", "berry", "bison", "blade", "blaze", "blend", "blimp",
    "bloom", "bluff", "board", "boat", "bolt", "bonus", "book", "boot",
    "border", "boulder", "boxer", "brace", "braid", "brake", "branch", "brass",
    "bread", "breeze", "brick", "bridge", "bright", "brine", "broad", "brook",
    "broom", "brown", "brush", "bubble", "bucket", "buddy", "buffer", "bugle",
    "build", "bulb", "bull", "bundle", "bunker", "buoy", "burrow", "burst",
    "butter", "button", "cabin", "cable", "cactus", "cadet", "cage", "cairn",
    "camel", "camera", "camp", "canal", "candle", "candy", "canyon", "cape",
    "capon", "card", "cargo", "carol", "carpet", "carrot", "cart", "carve",
    "castle", "catch", "cattle", "cause", "cavern", "cedar", "cellar", "cement",
    "center", "chain", "chair", "chalk", "champ", "chance", "change", "chant",
    "chapel", "charm", "chart", "chase", "check", "cheek", "cheese", "cherry",
    "chess", "chest", "chick", "chief", "chill", "chime", "chimp", "china",
    "chip", "chisel", "choice", "choir", "chord", "chrome", "chunk", "churn",
    "cider", "cigar", "cinder", "cinema", "circle", "circus", "citron", "civic",
    "clamp", "clan", "clang", "clasp", "class", "claw", "clay", "clean",
    "clear", "cleat", "clerk", "click", "cliff", "climb", "cling", "clip",
    "cloak", "clock", "clone", "close", "cloth", "cloud", "clover", "clown",
    "club", "clump", "cluster", "coach", "coal", "coast", "cobra", "cocoa",
    "coffee", "coil", "coin", "cold", "collar", "colony", "color", "comet",
    "comic", "comma", "compass", "condor", "cone", "copper", "coral", "cord",
    "core", "cork", "corn", "corner", "corral", "cotton", "couch", "cougar",
    "count", "court", "cover", "coyote", "craft", "crane", "crank", "crash",
    "crate", "crater", "crawl", "crayon", "creek", "creep", "crest", "cricket",
    "crisp", "critic", "crook", "crop", "cross", "crow", "crowd", "crown",
    "crude", "cruise", "crumb", "crunch", "crust", "crypt", "crystal", "cub",
    "cube", "cuckoo", "cupid", "curb", "cure", "curl", "curry", "curtain",
    "curve", "custom", "cycle", "cypress", "dagger", "daily", "dairy", "daisy",
    "dance", "danger", "daring", "dart", "dash", "dawn", "day", "deacon",
    "deal", "dean", "debate", "decade", "deck", "decor", "decoy", "deed",
    "deep", "deer", "delta", "deluge", "denim", "dental", "depot", "depth",
    "derby", "desert", "desk", "detail", "device", "dial", "diamond", "diary",
    "diesel", "digit", "diner", "dingo", "dinner", "diode", "direct", "disc",
    "dish", "disk", "ditch", "diver", "dock", "doctor", "dodge", "dollar",
    "dolphin", "dome", "donor", "donut", "door", "dorsal", "double", "dove",
    "down", "dozen", "draft", "dragon", "drain", "drama", "drape", "draw",
    "dream", "dress", "drift", "drill", "drink", "drive", "drone", "drop",
    "drum", "dryad", "duck", "duel", "duet", "dune", "dusk", "dust",
    "duty", "dwarf", "dwell", "dynamo", "eagle", "earth", "easel", "east",
    "ebony", "echo", "eclipse", "edge", "editor", "eel", "effort", "egg",
    "egret", "eight", "elbow", "elder", "elect", "elf", "elk", "elm",
    "ember", "emblem", "emerald", "empire", "empty", "enamel", "encore", "end",
    "engine", "enigma", "entry", "envoy", "epoch", "equal", "equator", "era",
    "errand", "escape", "essay", "estate", "ether", "ethic", "evade", "even",
    "event", "ever", "evoke", "exact", "exam", "excel", "exile", "exit",
    "exotic", "expand", "expert", "export", "extend", "extra", "fable", "fabric",
    "facet", "fact", "factor", "fade", "falcon", "falls", "fame", "family",
    "fancy", "fang", "farm", "fast", "father", "faucet", "fault", "fauna",
    "favor", "feast", "feather", "feature", "felix", "melon", "fence", "fern",
    "ferry", "fetch", "fever", "fiber", "field", "fiesta", "fig", "fight",
    "figure", "file", "film", "filter", "final", "finch", "find", "fine",
    "finger", "finish", "fjord", "flag", "flame", "flank", "flare", "flash",
    "flask", "flat", "flavor", "flax", "fleece", "fleet", "flesh", "flick",
    "flight", "flint", "flip", "float", "flock", "flood", "floor", "flora",
    "floss", "flour", "flow", "flower", "fluid", "fluke", "flute", "foam",
    "focus", "fog", "foil", "fold", "folk", "follow", "fond", "font",
    "food", "foot", "forage", "force", "ford", "forest", "forge", "fork",
    "form", "fort", "forum", "fossil", "foster", "found", "fountain", "four",
    "fox", "frame", "frank", "fraud", "freak", "free", "fresh", "friar",
    "fridge", "friend", "fright", "fringe", "frog", "front", "frost", "frown",
    "frozen", "fruit", "fuel", "full", "fume", "fund", "fungus", "funk",
    "funnel", "fur", "fury", "fuse", "fusion", "future", "fuzzy", "gadget",
    "gain", "galaxy", "gale", "galley", "gallop", "game", "gamma", "gander",
    "garage", "garden", "garlic", "garnet", "gasp", "gate", "gather", "gauge",
    "gaunt", "gauze", "gavel", "gaze", "gear", "gecko", "gem", "gender",
    "genius", "gentle", "genus", "geode", "gerbil", "ghost", "giant", "gift",
    "ginger", "giraffe", "girdle", "give", "glacier", "glad", "glade", "glance",
)


def _shuffle_secure(items: List[str]) -> None:
    """In-place Fisher-Yates shuffle using CSPRNG secrets.randbelow."""
    for i in range(len(items) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        items[i], items[j] = items[j], items[i]


def _strength_label(bits: float) -> str:
    if bits < 40:
        return "Weak"
    if bits < 64:
        return "Moderate"
    if bits < 96:
        return "Strong"
    return "Very Strong"


def generate_password(
    *,
    length: int = 20,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False,
    custom_charset: Optional[str] = None,
    count: int = 1,
) -> Dict[str, Any]:
    """Generate CSPRNG random passwords and compute pool entropy."""
    if length <= 0:
        raise TdeError("--length must be a positive integer.")
    if count <= 0:
        raise TdeError("--count must be a positive integer.")

    groups: List[str] = []
    if custom_charset is not None:
        pool_chars = "".join(dict.fromkeys(custom_charset))
        if exclude_ambiguous:
            pool_chars = "".join(c for c in pool_chars if c not in _AMBIGUOUS)
        if not pool_chars:
            raise TdeError("Custom character set is empty after filtering.")
        groups = [pool_chars]
    else:
        raw_groups = []
        if use_upper:
            raw_groups.append(string.ascii_uppercase)
        if use_lower:
            raw_groups.append(string.ascii_lowercase)
        if use_digits:
            raw_groups.append(string.digits)
        if use_symbols:
            raw_groups.append(_SYMBOLS)
        for grp in raw_groups:
            filtered = "".join(c for c in grp if not (exclude_ambiguous and c in _AMBIGUOUS))
            if filtered:
                groups.append(filtered)
        if not groups:
            raise TdeError("At least one character class must remain enabled.")
        pool_chars = "".join(dict.fromkeys("".join(groups)))

    if length < len(groups):
        raise TdeError(
            f"--length ({length}) is shorter than the number of active character classes ({len(groups)})."
        )

    results: List[str] = []
    for _ in range(count):
        chars = [secrets.choice(grp) for grp in groups]
        chars.extend(secrets.choice(pool_chars) for _ in range(length - len(groups)))
        _shuffle_secure(chars)
        results.append("".join(chars))

    entropy_bits = round(length * math.log2(len(pool_chars)), 2)
    return {
        "mode": "password",
        "secrets": results,
        "entropy_bits": entropy_bits,
        "strength": _strength_label(entropy_bits),
        "pool_size": len(pool_chars),
        "length": length,
    }


def _load_wordlist(wordlist_path: Optional[str]) -> Sequence[str]:
    if not wordlist_path:
        return _BUILTIN_WORDS
    path = os.path.expanduser(wordlist_path)
    if not os.path.isfile(path):
        raise TdeError(f"Wordlist file not found: {path}")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            words = [line.strip().split()[-1] for line in fh if line.strip() and not line.strip().startswith("#")]
    except OSError as exc:
        raise TdeError(f"Cannot read wordlist '{path}': {exc}")
    unique = list(dict.fromkeys(w for w in words if w))
    if len(unique) < 16:
        raise TdeError("Wordlist must contain at least 16 unique words.")
    return unique


def generate_passphrase(
    *,
    words: int = 6,
    separator: str = "-",
    capitalize: bool = False,
    wordlist_path: Optional[str] = None,
    count: int = 1,
) -> Dict[str, Any]:
    """Generate CSPRNG diceware-style passphrases."""
    if words <= 0:
        raise TdeError("--words must be a positive integer.")
    if count <= 0:
        raise TdeError("--count must be a positive integer.")

    vocab = _load_wordlist(wordlist_path)
    results: List[str] = []
    for _ in range(count):
        chosen = [secrets.choice(vocab) for _ in range(words)]
        if capitalize:
            chosen = [w.capitalize() for w in chosen]
        results.append(separator.join(chosen))

    entropy_bits = round(words * math.log2(len(vocab)), 2)
    return {
        "mode": "passphrase",
        "secrets": results,
        "entropy_bits": entropy_bits,
        "strength": _strength_label(entropy_bits),
        "wordlist_size": len(vocab),
        "words": words,
    }


def generate_token(
    *,
    token_type: str = "urlsafe",
    num_bytes: int = 32,
    prefix: str = "",
    count: int = 1,
) -> Dict[str, Any]:
    """Generate CSPRNG API keys / tokens in hex, base64, urlsafe, or alnum format."""
    if num_bytes <= 0:
        raise TdeError("--bytes must be a positive integer.")
    if count <= 0:
        raise TdeError("--count must be a positive integer.")

    import base64

    results: List[str] = []
    kind = token_type.lower()
    if kind == "hex":
        for _ in range(count):
            results.append(prefix + secrets.token_hex(num_bytes))
        entropy_bits = float(num_bytes * 8)
    elif kind == "urlsafe":
        for _ in range(count):
            results.append(prefix + secrets.token_urlsafe(num_bytes))
        entropy_bits = float(num_bytes * 8)
    elif kind == "base64":
        for _ in range(count):
            raw = secrets.token_bytes(num_bytes)
            results.append(prefix + base64.b64encode(raw).decode("ascii"))
        entropy_bits = float(num_bytes * 8)
    elif kind == "alnum":
        alphabet = string.ascii_letters + string.digits
        for _ in range(count):
            results.append(prefix + "".join(secrets.choice(alphabet) for _ in range(num_bytes)))
        entropy_bits = round(num_bytes * math.log2(len(alphabet)), 2)
    else:
        raise TdeError(f"Unknown token type '{token_type}'. Choose from: urlsafe, hex, base64, alnum")

    return {
        "mode": f"token:{kind}",
        "secrets": results,
        "entropy_bits": entropy_bits,
        "strength": _strength_label(entropy_bits),
    }
