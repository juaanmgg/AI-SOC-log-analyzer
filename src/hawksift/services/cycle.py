"""Un ciclo de análisis: el mismo para la vigilancia y para el banco de pruebas."""

from collections.abc import Iterable, Mapping

from hawksift.services.analyzer import SOCAnalyzer
from hawksift.services.candidates import CandidateSelector
from hawksift.services.collector import collect_suspicious_logs
from hawksift.services.correlation import LongTermCorrelator


def run_analysis_cycle(
    lines: Iterable[str],
    selector: CandidateSelector,
    analyzer: SOCAnalyzer,
    correlator: LongTermCorrelator | None = None,
) -> Mapping[str, list[str]] | None:
    """Agrupa la ventana, añade lo que ve la correlación larga y lo analiza una vez.

    Las IPs de la ventana corta conservan sus líneas; las de la correlación larga
    aportan sus muestras y una nota de contexto. Ambas pasan por los mismos filtros
    (whitelist, bloqueo vigente y cooldown).
    """
    candidates = selector.select(collect_suspicious_logs(lines))
    context: dict[str, str] = {}
    if correlator is not None:
        findings = correlator.findings()
        extra = selector.select(
            {ip: finding.lines for ip, finding in findings.items() if ip not in candidates},
            min_lines=1,
        )
        candidates.update(extra)
        context = {ip: findings[ip].note for ip in candidates if ip in findings}
    if not candidates:
        return None
    result = analyzer.process(candidates, context) if context else analyzer.process(candidates)
    selector.mark_sent(candidates)
    if correlator is not None:
        correlator.mark_reported(context)
    return result
