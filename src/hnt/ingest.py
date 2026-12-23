import logging
import subprocess
from datetime import datetime
from pathlib import Path

import duckdb

log = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / 'data' / 'raw'
BRONZE = ROOT / 'data' / 'bronze'

FIELDS = [
    'frame.time_epoch', 'ip.src', 'ip.dst', 'ip.proto',
    'tcp.dstport', 'udp.dstport', 'frame.len',
    'dns.qry.name', 'tls.handshake.extensions_server_name',
]
COLS = ['ts_epoch', 'src_ip', 'dst_ip', 'proto', 'tcp_dport',
        'udp_dport', 'bytes', 'dns_name', 'sni']


def pcap_to_csv(pcap: Path, csv: Path) -> None:
    cmd = ['tshark', '-r', str(pcap), '-Y', 'ip', '-T', 'fields',
           '-E', 'separator=,', '-E', 'quote=d', '-E', 'occurrence=f']
    for field in FIELDS:
        cmd += ['-e', field]
    with open(csv, 'w') as out :
        print(','.join(COLS), file=out, flush=True)
        subprocess.run(cmd, stdout=out, check=True)



def csv_to_bronze(csv: Path, out: Path) -> None :
    con = duckdb.connect()
    con.execute(f'''
        COPY (
            SELECT
                epoch_ms(CAST(CAST(ts_epoch AS DOUBLE) * 1000 AS BIGINT)) AS ts,
                src_ip,
                dst_ip,
                TRY_CAST(NULLIF(proto, '') AS INTEGER) AS proto,
                COALESCE(TRY_CAST(NULLIF(tcp_dport, '') AS INTEGER),
                        TRY_CAST(NULLIF(udp_dport, '') AS INTEGER)) AS dst_port,
                TRY_CAST(NULLIF(bytes, '') AS INTEGER) AS bytes,
                NULLIF(dns_name, '') AS dns_name,
                NULLIF(sni, '') AS sni
            FROM read_csv('{csv}', header=true, all_varchar=true)
        ) TO '{out}' (FORMAT PARQUET)
    ''')



def main() -> None:
    logging.basicConfig(level=logging.INFO)
    pcaps = sorted(RAW.glob('capture_*.pcap'))
    for pcap in pcaps[:-1]:
        day = datetime.strptime(pcap.stem.split('_')[1], '%Y%m%d').date()
        out = BRONZE / f'dt={day}' / f'{pcap.stem}.parquet'
        if out.exists():
            continue
        out.parent.mkdir(parents=True, exist_ok=True)
        csv = pcap.with_suffix('.csv')
        pcap_to_csv(pcap, csv)
        csv_to_bronze(csv, out)
        csv.unlink()
        logging.info('ingéré %s', pcap.name)



if __name__== '__main__':
    main()