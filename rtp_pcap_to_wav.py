#!/usr/bin/env python3
"""Convert AMR-WB RTP streams within a PCAP file into a WAV file.

This script extracts RTP payloads encoded with AMR-WB from the given
PCAP file, assembles them into a temporary `.awb` container and then
uses `ffmpeg` to transcode the audio into a standard WAV file.  By
default it only processes RTP packets whose payload type is ``97``—the
commonly used dynamic type for AMR-WB—though a different type can be
specified on the command line.

Example:
    python rtp_pcap_to_wav.py input.pcap output.wav
    python rtp_pcap_to_wav.py input.pcap output.wav --pt 98
"""

import argparse
import os
import subprocess
import tempfile

try:
    from scapy.all import rdpcap, RTP
except Exception as exc:  # pragma: no cover - scapy import is required
    raise SystemExit("scapy is required to run this script: %s" % exc)


def extract_amrwb(pcap_path: str, awb_path: str, payload_type: int) -> None:
    """Extract AMR-WB payloads from RTP packets in *pcap_path* into *awb_path*.

    Only packets whose RTP ``payload_type`` matches ``payload_type`` are
    written to the resulting AMR-WB file.
    """
    packets = rdpcap(pcap_path)
    with open(awb_path, "wb") as awb:
        awb.write(b"#!AMR-WB\n")
        for pkt in packets:
            if RTP in pkt and int(pkt[RTP].payload_type) == payload_type:
                awb.write(bytes(pkt[RTP].payload))


def convert_to_wav(awb_path: str, wav_path: str) -> None:
    """Invoke ffmpeg to convert *awb_path* into *wav_path*."""
    subprocess.run([
        "ffmpeg",
        "-y",  # overwrite output if exists
        "-f",
        "amr",
        "-i",
        awb_path,
        wav_path,
    ], check=True)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Convert AMR-WB RTP packets in a PCAP file to WAV"
    )
    parser.add_argument("pcap", help="Input PCAP file containing RTP packets")
    parser.add_argument("wav", help="Output WAV file")
    parser.add_argument(
        "--pt",
        type=int,
        default=97,
        help="RTP payload type carrying AMR-WB audio (default: 97)",
    )
    args = parser.parse_args()

    with tempfile.NamedTemporaryFile(suffix=".awb", delete=False) as tmp:
        temp_awb = tmp.name

    try:
        extract_amrwb(args.pcap, temp_awb, args.pt)
        convert_to_wav(temp_awb, args.wav)
    finally:
        if os.path.exists(temp_awb):
            os.remove(temp_awb)


if __name__ == "__main__":
    main()
