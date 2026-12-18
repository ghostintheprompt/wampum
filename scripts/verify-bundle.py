#!/usr/bin/env python3
"""Zero-dependency offline verifier for Wampum Ed25519 + RFC 6962 Merkle + SARIF 2.1.0 bundles."""
import hashlib, json, os, re, sys

Q = (1 << 255) - 19
L = (1 << 252) + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, Q - 2, Q)) % Q
I = pow(2, (Q - 1) // 4, Q)
HEX64 = re.compile(r"^[0-9a-f]{64}$")
LEVELS = {"none", "note", "warning", "error"}


def _xrecover(y, sign):
    if y >= Q:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, Q - 2, Q) % Q
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (Q + 3) // 8, Q)
    if (x * x - x2) % Q != 0:
        x = (x * I) % Q
    if (x * x - x2) % Q != 0:
        return None
    return Q - x if (x & 1) != sign else x


BY = (4 * pow(5, Q - 2, Q)) % Q
BX = _xrecover(BY, 0)
B_EXT = (BX, BY, 1, BX * BY % Q)


def _add(P, R):
    A = (P[1] - P[0]) * (R[1] - R[0]) % Q
    Bv = (P[1] + P[0]) * (R[1] + R[0]) % Q
    C = 2 * P[3] * R[3] * D % Q
    Dv = 2 * P[2] * R[2] % Q
    E, F, G, H = (Bv - A) % Q, (Dv - C) % Q, (Dv + C) % Q, (Bv + A) % Q
    return (E * F % Q, G * H % Q, F * G % Q, E * H % Q)


def _mul(s, P):
    R, cur = (0, 1, 1, 0), P
    while s > 0:
        if s & 1:
            R = _add(R, cur)
        cur = _add(cur, cur)
        s >>= 1
    return R


def _decode(b):
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    x = _xrecover(y, (b[31] >> 7) & 1)
    return None if x is None else (x, y, 1, x * y % Q)


def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= L:
        return False
    A, R = _decode(pub), _decode(sig[:32])
    if A is None or R is None:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % L
    lhs, rhs = _mul(8 * S, B_EXT), _mul(8, _add(R, _mul(k, A)))
    return (lhs[0] * rhs[2] - rhs[0] * lhs[2]) % Q == 0 and (lhs[1] * rhs[2] - rhs[1] * lhs[2]) % Q == 0


def merkle_root(leaves):
    if not leaves:
        return hashlib.sha256(b"\x00").hexdigest()
    lvl = [hashlib.sha256(b"\x00" + f"{x['id']}:{x['file']}:{x['bytes']}:{x['sha256']}".encode()).digest() for x in leaves]
    while len(lvl) > 1:
        lvl = [hashlib.sha256(b"\x01" + lvl[i] + lvl[i + 1]).digest() if i + 1 < len(lvl) else lvl[i] for i in range(0, len(lvl), 2)]
    return lvl[0].hex()


def _is_hex64(value):
    return isinstance(value, str) and HEX64.fullmatch(value) is not None


def _nonempty(value):
    return isinstance(value, str) and bool(value.strip())


def validate_sarif(sarif, evidence_leaves):
    """Validate the SARIF 2.1.0 structure Wampum emits and bind host receipts to evidence leaves."""
    errors = []
    if not isinstance(sarif, dict):
        return ["SARIF root must be a JSON object."]
    if sarif.get("version") != "2.1.0":
        errors.append("SARIF version must be 2.1.0.")
    schema = sarif.get("$schema")
    if not isinstance(schema, str) or "sarif-2.1.0" not in schema:
        errors.append("SARIF $schema must identify sarif-2.1.0.")
    runs = sarif.get("runs")
    if not isinstance(runs, list) or not runs:
        return errors + ["SARIF runs must be a non-empty array."]
    leaf_hashes = {
        leaf.get("sha256")
        for leaf in evidence_leaves
        if isinstance(leaf, dict) and _is_hex64(leaf.get("sha256"))
    }
    for run_index, run in enumerate(runs):
        prefix = f"runs[{run_index}]"
        if not isinstance(run, dict):
            errors.append(f"{prefix} must be an object.")
            continue
        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, dict) else None
        if not isinstance(driver, dict):
            errors.append(f"{prefix}.tool.driver is required.")
            continue
        if not _nonempty(driver.get("name")):
            errors.append(f"{prefix}.tool.driver.name is required.")
        rules = driver.get("rules")
        if not isinstance(rules, list):
            errors.append(f"{prefix}.tool.driver.rules must be an array.")
            rules = []
        rule_ids = []
        for rule_index, rule in enumerate(rules):
            rp = f"{prefix}.tool.driver.rules[{rule_index}]"
            if not isinstance(rule, dict):
                errors.append(f"{rp} must be an object.")
                continue
            rule_id = rule.get("id")
            if not _nonempty(rule_id):
                errors.append(f"{rp}.id is required.")
            else:
                rule_ids.append(rule_id)
            short = rule.get("shortDescription")
            if not isinstance(short, dict) or not _nonempty(short.get("text")):
                errors.append(f"{rp}.shortDescription.text is required.")
            default = rule.get("defaultConfiguration")
            if not isinstance(default, dict) or default.get("level") not in LEVELS:
                errors.append(f"{rp}.defaultConfiguration.level is invalid.")
            props = rule.get("properties")
            if not isinstance(props, dict) or not isinstance(props.get("tags"), list):
                errors.append(f"{rp}.properties.tags is required.")
        if len(rule_ids) != len(set(rule_ids)):
            errors.append(f"{prefix}.tool.driver.rules contains duplicate ids.")
        automation = run.get("automationDetails")
        if not isinstance(automation, dict) or not _nonempty(automation.get("id")):
            errors.append(f"{prefix}.automationDetails.id is required.")
        results = run.get("results")
        if not isinstance(results, list):
            errors.append(f"{prefix}.results must be an array.")
            continue
        for result_index, result in enumerate(results):
            rp = f"{prefix}.results[{result_index}]"
            if not isinstance(result, dict):
                errors.append(f"{rp} must be an object.")
                continue
            rule_id = result.get("ruleId")
            if rule_id not in rule_ids:
                errors.append(f"{rp}.ruleId does not match a rule.")
            rule_index_value = result.get("ruleIndex")
            if not isinstance(rule_index_value, int) or rule_index_value < 0 or rule_index_value >= len(rule_ids) or rule_ids[rule_index_value] != rule_id:
                errors.append(f"{rp}.ruleIndex does not index its ruleId.")
            if result.get("level") not in LEVELS:
                errors.append(f"{rp}.level is invalid.")
            message = result.get("message")
            if not isinstance(message, dict) or not _nonempty(message.get("text")):
                errors.append(f"{rp}.message.text is required.")
            locations = result.get("locations")
            if not isinstance(locations, list) or not locations:
                errors.append(f"{rp}.locations must be a non-empty array.")
            else:
                physical = locations[0].get("physicalLocation") if isinstance(locations[0], dict) else None
                artifact = physical.get("artifactLocation") if isinstance(physical, dict) else None
                if not isinstance(artifact, dict) or not _nonempty(artifact.get("uri")):
                    errors.append(f"{rp}.locations[0].physicalLocation.artifactLocation.uri is required.")
            fingerprints = result.get("partialFingerprints")
            if not isinstance(fingerprints, dict):
                errors.append(f"{rp}.partialFingerprints is required.")
            else:
                for key in ("contractSha256", "primaryReceiptSha256", "hostReceiptsSha256"):
                    if not _is_hex64(fingerprints.get(key)):
                        errors.append(f"{rp}.partialFingerprints.{key} must be a SHA-256 hex digest.")
            props = result.get("properties")
            if not isinstance(props, dict):
                errors.append(f"{rp}.properties is required.")
                continue
            if not _nonempty(props.get("cwe")):
                errors.append(f"{rp}.properties.cwe is required.")
            for key in ("owaspWeb2021", "owaspAPI2023", "owaspLLM2025"):
                if not isinstance(props.get(key), str):
                    errors.append(f"{rp}.properties.{key} must be a string.")
            host_receipts = props.get("hostReceipts")
            if not isinstance(host_receipts, list) or not host_receipts:
                errors.append(f"{rp}.properties.hostReceipts must be a non-empty array.")
                continue
            host_digests = {receipt.get("sha256") for receipt in host_receipts if isinstance(receipt, dict)}
            if isinstance(fingerprints, dict) and fingerprints.get("primaryReceiptSha256") not in host_digests:
                errors.append(f"{rp}.partialFingerprints.primaryReceiptSha256 must match an embedded hostReceipt.")
            for receipt_index, receipt in enumerate(host_receipts):
                hp = f"{rp}.properties.hostReceipts[{receipt_index}]"
                if not isinstance(receipt, dict):
                    errors.append(f"{hp} must be an object.")
                    continue
                if receipt.get("kind") != "hostReceipt":
                    errors.append(f"{hp}.kind must be hostReceipt.")
                if not _nonempty(receipt.get("id")):
                    errors.append(f"{hp}.id is required.")
                digest = receipt.get("sha256")
                if not _is_hex64(digest):
                    errors.append(f"{hp}.sha256 must be a SHA-256 hex digest.")
                elif digest not in leaf_hashes:
                    errors.append(f"{hp}.sha256 is not present in evidenceLeaves.")
                if not isinstance(receipt.get("bytes"), int) or receipt.get("bytes", -1) < 0:
                    errors.append(f"{hp}.bytes must be a non-negative integer.")
                if not _nonempty(receipt.get("file")):
                    errors.append(f"{hp}.file is required.")
    return errors


def verify_bundle(bundle_dir: str) -> int:
    att_path = os.path.join(bundle_dir, "attestation.sig.json")
    env = json.load(open(att_path, "rb"))
    payload = env["payload"]
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if hashlib.sha256(canonical).hexdigest() != env["payloadSHA256"]:
        print("FAIL: Canonical payload SHA-256 mismatch.")
        return 1
    if not ed25519_verify(bytes.fromhex(env["publicKeyHex"]), canonical, bytes.fromhex(env["signatureHex"])):
        print("FAIL: Ed25519 signature invalid.")
        return 1
    if merkle_root(payload["evidenceLeaves"]) != payload["evidenceMerkleRoot"]:
        print("FAIL: RFC 6962 Merkle root mismatch.")
        return 1
    md_path = os.path.join(bundle_dir, "report.md")
    if not os.path.isfile(md_path):
        print("FAIL: Missing report.md.")
        return 1
    if hashlib.sha256(open(md_path, "rb").read()).hexdigest() != payload["reportMarkdownSHA256"]:
        print("FAIL: report.md tampered on disk.")
        return 1

    html_path = os.path.join(bundle_dir, "report.html")
    html_hash = payload.get("reportHTMLSHA256")
    if html_hash is not None:
        if not _is_hex64(html_hash):
            print("FAIL: reportHTMLSHA256 is not a SHA-256 hex digest.")
            return 1
        if not os.path.isfile(html_path):
            print("FAIL: Missing report.html.")
            return 1
        if hashlib.sha256(open(html_path, "rb").read()).hexdigest() != html_hash:
            print("FAIL: report.html tampered on disk.")
            return 1

    sarif_path = os.path.join(bundle_dir, "report.sarif.json")
    sarif_hash = payload.get("reportSARIFSHA256")
    if sarif_hash is not None:
        if not _is_hex64(sarif_hash):
            print("FAIL: reportSARIFSHA256 is not a SHA-256 hex digest.")
            return 1
        if not os.path.isfile(sarif_path):
            print("FAIL: Missing report.sarif.json.")
            return 1
        raw_sarif = open(sarif_path, "rb").read()
        if hashlib.sha256(raw_sarif).hexdigest() != sarif_hash:
            print("FAIL: report.sarif.json tampered on disk.")
            return 1
        try:
            sarif = json.loads(raw_sarif)
        except Exception as exc:
            print(f"FAIL: report.sarif.json is not valid JSON: {exc}")
            return 1
        errors = validate_sarif(sarif, payload.get("evidenceLeaves", []))
        if errors:
            for error in errors:
                print(f"FAIL: SARIF: {error}")
            return 1
    elif os.path.isfile(sarif_path):
        try:
            sarif = json.load(open(sarif_path, "rb"))
        except Exception as exc:
            print(f"FAIL: report.sarif.json is not valid JSON: {exc}")
            return 1
        errors = validate_sarif(sarif, payload.get("evidenceLeaves", []))
        if errors:
            for error in errors:
                print(f"FAIL: SARIF: {error}")
            return 1

    ev_dir = os.path.join(bundle_dir, "evidence")
    checked = 0
    if payload["evidenceLeaves"] and not os.path.isdir(ev_dir):
        print("FAIL: Missing evidence directory.")
        return 1
    for leaf in payload["evidenceLeaves"]:
        fp = os.path.join(ev_dir, f"{leaf['id']}-{leaf['file']}")
        if not os.path.isfile(fp):
            print(f"FAIL: Missing evidence file {fp}")
            return 1
        raw = open(fp, "rb").read()
        if len(raw) != leaf["bytes"] or hashlib.sha256(raw).hexdigest() != leaf["sha256"]:
            print(f"FAIL: Tampered evidence file {fp}")
            return 1
        checked += 1
    print(f"VERIFIED: {payload['engagementID']} · {env['keyFingerprint']} · Merkle {payload['evidenceMerkleRoot'][:16]}… · {checked} evidence file(s) intact · SARIF 2.1.0 structurally valid.")
    return 0


if __name__ == "__main__":
    sys.exit(verify_bundle(sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))))
