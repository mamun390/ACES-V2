"""Download the public raw data used by ACES-V2 into data/.

Raw files are not stored in the Git repository (size and third-party copyright).
This script fetches them from their original sources so the calibration tables
in data/calibration/ can be rebuilt with build_calibration_tables.py.

Run:  python data/scripts/download_data.py            (everything)
      python data/scripts/download_data.py --skip-px4 (skip the ~290 MB of flight logs)
"""
import argparse
import csv
import os
import sys
import urllib.request
import zipfile

DATA = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UA = {"User-Agent": "Mozilla/5.0 (ACES-V2 research data downloader)"}

FILES = {
    "traffic_mavlink/common.xml":
        "https://raw.githubusercontent.com/mavlink/mavlink/master/message_definitions/v1.0/common.xml",
    "traffic_mavlink/minimal.xml":
        "https://raw.githubusercontent.com/mavlink/mavlink/master/message_definitions/v1.0/minimal.xml",
    # Rodrigues et al. 2021, DJI Matrice 100 dataset, CC BY 4.0, doi:10.1184/R1/12683453.v3
    "drone_energy_dji_m100/README.txt": "https://ndownloader.figshare.com/files/26405786",
    "drone_energy_dji_m100/parameters.csv": "https://ndownloader.figshare.com/files/26385034",
    "drone_energy_dji_m100/flights.zip": "https://ndownloader.figshare.com/files/26385070",
    "datasheets/TI_CC2420_datasheet.pdf": "https://www.ti.com/lit/ds/symlink/cc2420.pdf",
    "datasheets/TI_CC2520_datasheet.pdf": "https://www.ti.com/lit/ds/symlink/cc2520.pdf",
    "datasheets/Espressif_ESP32_datasheet.pdf":
        "https://www.espressif.com/sites/default/files/documentation/esp32_datasheet_en.pdf",
    "crypto_benchmarks/oryx_crypto_benchmark_stm32f4.html":
        "https://oryx-embedded.com/benchmark/st/crypto-stm32f4.html",
    "crypto_benchmarks/oryx_crypto_benchmark_stm32l4.html":
        "https://oryx-embedded.com/benchmark/st/crypto-stm32l4.html",
    "crypto_benchmarks/ascon-c_README.md": "https://raw.githubusercontent.com/ascon/ascon-c/main/README.md",
    "standards/NIST.SP.800-232_Ascon.pdf":
        "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-232.pdf",
    "standards/RFC9528.pdf": "https://www.rfc-editor.org/rfc/rfc9528.pdf",
    "standards/RFC9529.pdf": "https://www.rfc-editor.org/rfc/rfc9529.pdf",
    "standards/RFC8613.txt": "https://www.rfc-editor.org/rfc/rfc8613.txt",
    "standards/RFC7748.txt": "https://www.rfc-editor.org/rfc/rfc7748.txt",
    "standards/RFC8032.txt": "https://www.rfc-editor.org/rfc/rfc8032.txt",
    "standards/RFC8439.txt": "https://www.rfc-editor.org/rfc/rfc8439.txt",
    "reference_papers/Rodrigues2021_DJI_M100_dataset_arXiv.pdf": "https://arxiv.org/pdf/2103.13313",
    "reference_papers/Jacomme2023_EDHOC_formal_analysis_USENIX.pdf":
        "https://www.usenix.org/system/files/usenixsecurity23-jacomme.pdf",
    "reference_papers/FujiiAranha_Curve25519_ARM_SBSeg.pdf":
        "https://sol.sbc.org.br/index.php/sbseg_estendido/article/download/4142/4071",
    "reference_papers/Blanchet2016_ProVerif_FnT.pdf":
        "https://bblanche.gitlabpages.inria.fr/publications/BlanchetFnTPS16.pdf",
    "reference_papers/ProVerif_manual.pdf": "https://bblanche.gitlabpages.inria.fr/proverif/manual.pdf",
}


def fetch(rel_path, url):
    dest = os.path.join(DATA, rel_path)
    if os.path.exists(dest) and os.path.getsize(dest) > 0:
        print(f"exists   {rel_path}")
        return
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=600) as r:
            data = r.read()
        with open(dest, "wb") as f:
            f.write(data)
        print(f"ok       {rel_path} ({len(data) / 1e6:.1f} MB)")
    except Exception as e:  # keep going; report at the end
        print(f"FAILED   {rel_path}: {e}", file=sys.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-px4", action="store_true", help="do not download PX4 flight logs")
    args = ap.parse_args()

    for rel, url in FILES.items():
        fetch(rel, url)

    zip_path = os.path.join(DATA, "drone_energy_dji_m100", "flights.zip")
    flights_dir = os.path.join(DATA, "drone_energy_dji_m100", "flights")
    if os.path.exists(zip_path) and not os.path.isdir(flights_dir):
        zipfile.ZipFile(zip_path).extractall(flights_dir)
        print("unzipped drone_energy_dji_m100/flights.zip")

    if not args.skip_px4:
        with open(os.path.join(DATA, "px4_logs", "selected_logs.csv"), encoding="utf-8") as f:
            for row in csv.DictReader(f):
                fetch(f"px4_logs/{row['log_id']}.ulg", row["download_url"])


if __name__ == "__main__":
    main()
