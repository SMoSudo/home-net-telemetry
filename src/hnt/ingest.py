import logging
import subprocess
from collections.abc import Iterable
from datetime import date, datetime
from pathlib import Path

import duckdb

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
RAW_DIR = PROJECT_ROOT / 'data' / 'raw'
BRONZE_DIR = PROJECT_ROOT / 'data' / 'bronze'

CAPTURE_PATTERN = 'capture_*.pcap'
CAPTURE_DATE_FORMAT = '%Y%m%d'

TSHARK_FIELD_BY_CSV_COLUMN = {
    'ts_epoch': 'frame.time_epoch',
    'src_ip': 'ip.src',
    'dst_ip': 'ip.dst',
    'proto': 'ip.proto',
    'tcp_dport': 'tcp.dstport',
    'udp_dport': 'udp.dstport',
    'bytes': 'frame.len',
    'dns_name': 'dns.qry.name',
    'sni': 'tls.handshake.extensions_server_name',
}

BRONZE_QUERY = '''
    SELECT
        epoch_ms(CAST(CAST(ts_epoch AS DOUBLE) * 1000 AS BIGINT)) AS ts,
        src_ip,
        dst_ip,
        TRY_CAST(proto AS INTEGER) AS proto,
        COALESCE(
            TRY_CAST(tcp_dport AS INTEGER),
            TRY_CAST(udp_dport AS INTEGER)
        ) AS dst_port,
        TRY_CAST(bytes AS INTEGER) AS bytes,
        NULLIF(dns_name, '') AS dns_name,
        NULLIF(sni, '') AS sni
    FROM read_csv(?, header = true, all_varchar = true)
'''


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    for pcap_path in find_completed_captures():
        parquet_path = bronze_path_for(pcap_path)
        already_ingested = parquet_path.exists()
        if already_ingested:
            continue
        ingest_capture(pcap_path, parquet_path)
        logger.info('ingéré %s', pcap_path.name)


def find_completed_captures() -> list[Path]:
    captures_oldest_first = sorted(RAW_DIR.glob(CAPTURE_PATTERN))
    return exclude_capture_in_progress(captures_oldest_first)


def bronze_path_for(pcap_path: Path) -> Path:
    day = parse_capture_date(pcap_path)
    return BRONZE_DIR / f'dt={day}' / f'{pcap_path.stem}.parquet'


def ingest_capture(pcap_path: Path, parquet_path: Path) -> None:
    csv_path = pcap_path.with_suffix('.csv')
    parquet_path.parent.mkdir(parents=True, exist_ok=True)

    export_pcap_to_csv(pcap_path, csv_path)
    convert_csv_to_parquet(csv_path, parquet_path)
    csv_path.unlink()


def exclude_capture_in_progress(captures_oldest_first: list[Path]) -> list[Path]:
    return captures_oldest_first[:-1]


def parse_capture_date(pcap_path: Path) -> date:
    _prefix, capture_date, *_suffix = pcap_path.stem.split('_')
    return datetime.strptime(capture_date, CAPTURE_DATE_FORMAT).date()


def export_pcap_to_csv(pcap_path: Path, csv_path: Path) -> None:
    write_csv_header(csv_path)
    append_packets_to_csv(pcap_path, csv_path)


def convert_csv_to_parquet(csv_path: Path, parquet_path: Path) -> None:
    with duckdb.connect() as connection:
        packets = connection.sql(BRONZE_QUERY, params=[str(csv_path)])
        packets.write_parquet(str(parquet_path))


def write_csv_header(csv_path: Path) -> None:
    header = ','.join(TSHARK_FIELD_BY_CSV_COLUMN.keys())
    csv_path.write_text(f'{header}\n')


def append_packets_to_csv(pcap_path: Path, csv_path: Path) -> None:
    with csv_path.open('a') as csv_file:
        subprocess.run(build_tshark_command(pcap_path), stdout=csv_file, check=True)


def build_tshark_command(pcap_path: Path) -> list[str]:
    read_capture = ['-r', str(pcap_path)]
    keep_only_ipv4_packets = ['-Y', 'ip']
    print_only_requested_fields = ['-T', 'fields']
    separate_values_with_commas = ['-E', 'separator=,']
    wrap_values_in_double_quotes = ['-E', 'quote=d']
    keep_first_occurrence_of_each_field = ['-E', 'occurrence=f']

    return [
        'tshark',
        *read_capture,
        *keep_only_ipv4_packets,
        *print_only_requested_fields,
        *separate_values_with_commas,
        *wrap_values_in_double_quotes,
        *keep_first_occurrence_of_each_field,
        *request_fields(TSHARK_FIELD_BY_CSV_COLUMN.values()),
    ]


def request_fields(tshark_fields: Iterable[str]) -> list[str]:
    options = []
    for tshark_field in tshark_fields:
        options.extend(['-e', tshark_field])
    return options


if __name__ == '__main__':
    main()
