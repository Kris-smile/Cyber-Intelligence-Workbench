"""Chinese rendering of the primary system's impact metrics in a selected CVSS vector."""


def impact_dimensions(vector):
    if not vector:
        return None
    header, *metrics = vector.upper().split("/")
    if header == "CVSS:4.0":
        names = {"VC": "机密性", "VI": "完整性", "VA": "可用性"}
    elif header in {"CVSS:3.0", "CVSS:3.1"}:
        names = {"C": "机密性", "I": "完整性", "A": "可用性"}
    else:
        return None
    values = dict(term.split(":", 1) for term in metrics if ":" in term)
    levels = {"H": "高", "L": "低", "N": "无"}
    if not all(values.get(key) in levels for key in names):
        return None
    return "、".join(f"{name}影响{levels[values[key]]}" for key, name in names.items())
