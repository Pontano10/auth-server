"""Generate planning inventories; no test is marked passed by this script."""
import argparse
import csv
import hashlib
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("asvs", type=Path, help="Official ASVS v5.0.0 JSON downloaded separately")
    parser.add_argument("--output", type=Path, default=Path("docs/security"))
    args = parser.parse_args()
    standard = json.loads(args.asvs.read_bytes())
    if standard.get("Version") != "5.0.0":
        raise ValueError("Expected the pinned ASVS 5.0.0 catalog")
    groups = json.loads(Path("docs/security/test-cases.json").read_text(encoding="utf-8"))["groups"]
    args.output.mkdir(parents=True, exist_ok=True)
    with (args.output / "test-matrix.csv").open("w", encoding="utf-8-sig", newline="") as out:
        writer = csv.writer(out)
        writer.writerow(["case_id", "familia", "asvs_capitulos", "escenario_y_criterio", "responsable", "estado", "evidencia"])
        for group in groups:
            for index, case in enumerate(group["cases"], 1):
                writer.writerow([f"SEC-{group['family']}-{index:02}", group["family"],
                                 ";".join(group["chapters"]), case, group["owner"], "PLANIFICADO", ""])
    count = 0
    # Rows already reviewed by hand (docs/security/INVENTARIO_DE_REGISTROS.md, P1.4) are kept.
    reviewed = {}
    existing = args.output / "asvs-controls.csv"
    if existing.exists():
        with existing.open(encoding="utf-8-sig", newline="") as old:
            for row in csv.DictReader(old):
                # Also keep reviewed "does not apply" proposals (PENDIENTE_REVISION) and the L3 review.
                if row["aplicabilidad"] != "POR_DETERMINAR" or row["estado"] != "PENDIENTE_VERIFICACION_COMPLETA":
                    reviewed[row["control_id"]] = row
    with (args.output / "asvs-controls.csv").open("w", encoding="utf-8-sig", newline="") as out:
        writer = csv.writer(out, lineterminator="\n")
        header = ["control_id", "nivel", "capitulo", "familias_candidatas", "aplicabilidad", "estado", "responsable", "evidencia", "justificacion"]
        writer.writerow(header)
        for chapter in standard["Requirements"]:
            code = chapter["Shortcode"]
            related = [group["family"] for group in groups if code in group["chapters"]]
            for section in chapter["Items"]:
                for control in section["Items"]:
                    count += 1
                    control_id = "v5.0.0-" + control["Shortcode"].removeprefix("V")
                    if control_id in reviewed:
                        writer.writerow([reviewed[control_id][h] for h in header])
                        continue
                    no_webrtc = code == "V17"
                    writer.writerow(["v5.0.0-" + control["Shortcode"].removeprefix("V"), control["L"], code,
                                     ";".join(related), "NO_APLICA_PROPUESTO" if no_webrtc else "POR_DETERMINAR",
                                     "PENDIENTE_REVISION" if no_webrtc else "PENDIENTE_VERIFICACION_COMPLETA",
                                     "Responsable seguridad", "",
                                     "No hay WebRTC en el alcance inspeccionado; confirmar inventario de despliegue" if no_webrtc else ""])
    metadata = {"asvs_version": "5.0.0", "controls": count,
                "planned_cases": sum(len(group["cases"]) for group in groups),
                "source": "https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.json",
                "source_sha256": hashlib.sha256(args.asvs.read_bytes()).hexdigest(),
                "note": "IDs and levels only. Candidate chapter mappings are not proof of individual control compliance."}
    (args.output / "catalog-metadata.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    print(f"Generated {count} ASVS control rows and {metadata['planned_cases']} planned cases")


if __name__ == "__main__":
    main()
