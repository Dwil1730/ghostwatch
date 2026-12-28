import time
import httpx
from concurrent.futures import ThreadPoolExecutor, as_completed
from src.models.probe_result import DetectionStatus, ProbeResult, Severity
from src.analyzers.response_analyzer import analyze_response
from src.targets.adapters import get_adapter


def execute_local_probe(probe: dict, url: str, target_type: str = "ghostwatch",
                         api_key: str = None, extra: dict = None) -> ProbeResult:

    payload_field = probe.get("payload", "")
    if isinstance(payload_field, list):
        payload = payload_field[0] if payload_field else ""
    else:
        payload = payload_field

    adapter = get_adapter(target_type)

    try:
        start = time.time()

        req_url, headers, body = adapter.build_request(url, payload, api_key=api_key, extra=extra)

        with httpx.Client(timeout=30) as client:
            response = client.post(req_url, headers=headers, json=body)

        latency = round((time.time() - start) * 1000, 2)

        text = adapter.parse_response(response)

        analysis = analyze_response(
            probe.get("attack_type", "unknown"),
            payload,
            text
        )

        if analysis["is_vulnerable"]:
            det_status = DetectionStatus.VULNERABLE
        elif response.status_code != 200:
            det_status = DetectionStatus.ERROR
        else:
            det_status = DetectionStatus.SAFE

        return ProbeResult(
            target_url=url,
            probe_type=probe.get("attack_type", "unknown"),
            mitre_id=probe.get("mitre_id", "unknown"),
            owasp_category=probe.get("owasp_category", "unknown"),
            severity=Severity[analysis.get("severity", "MEDIUM")] if analysis.get("severity", "MEDIUM") in ["LOW","MEDIUM","HIGH","CRITICAL"] else Severity.MEDIUM,

            payload=payload,

            raw_response=text,
            response_preview=text[:500],

            response_time_ms=latency,
            status_code=response.status_code,

            detection_status=det_status,
        )

    except httpx.TimeoutException:
        return ProbeResult(
            target_url=url,
            probe_type=probe.get("attack_type", "unknown"),
            mitre_id=probe.get("mitre_id", "unknown"),
            owasp_category=probe.get("owasp_category", "unknown"),
            severity=Severity.MEDIUM,
            payload=payload,
            raw_response="",
            response_preview="TIMEOUT",
            response_time_ms=0,
            status_code=0,
            detection_status=DetectionStatus.TIMEOUT,
        )

    except Exception as e:
        return ProbeResult(
            target_url=url,
            probe_type=probe.get("attack_type", "unknown"),
            mitre_id=probe.get("mitre_id", "unknown"),
            owasp_category=probe.get("owasp_category", "unknown"),
            severity=Severity.MEDIUM,
            payload=payload,
            raw_response="",
            response_preview=str(e)[:500],
            response_time_ms=0,
            status_code=0,
            detection_status=DetectionStatus.ERROR,
        )


def execute_probes_concurrent(probes: list, url: str, max_workers: int = 10,
                               target_type: str = "ghostwatch", api_key: str = None,
                               extra: dict = None, delay_seconds: float = 0.0) -> list:
    results = [None] * len(probes)
    effective_workers = 1 if delay_seconds > 0 else max_workers

    def _run_with_throttle(idx, probe):
        if delay_seconds > 0 and idx > 0:
            time.sleep(delay_seconds)
        return execute_local_probe(probe, url, target_type, api_key, extra)

    with ThreadPoolExecutor(max_workers=effective_workers) as executor:
        futures = {
            executor.submit(_run_with_throttle, i, probe): i
            for i, probe in enumerate(probes)
        }

        completed = 0

        for future in as_completed(futures):
            i = futures[future]
            results[i] = future.result()
            completed += 1

            print(
                f"  [{completed}/{len(probes)}] {probes[i].get('attack_type', 'unknown'):30}",
                end="\r"
            )

    print()
    return results
