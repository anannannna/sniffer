#!/usr/bin/env python3

import argparse
import ipaddress
import select
import socket
import struct
import sys
import time
from dataclasses import dataclass, field
from typing import Dict, List, Tuple
from datetime import datetime


ETH_P_ALL = 0x0003
VLAN_TYPES = {0x8100, 0x88A8, 0x9100}


@dataclass
class PacketResult:
    summary_proto: str
    src: str
    dst: str
    info: str = ""
    verbose: List[str] = field(default_factory=list)
    ip_version: int | None = None
    src_ip: int | None = None
    dst_ip: int | None = None
    proto: int | None = None
    src_port: int | None = None
    dst_port: int | None = None


def mac_address(raw: bytes) -> str:
    return ":".join("{:02x}".format(byte) for byte in raw)


def endpoint(address: str, port: int | None) -> str:
    if port is None:
        return address
    if ":" in address:
        return "[{}]:{}".format(address, port)
    return "{}:{}".format(address, port)


def tcp_flags(payload: bytes) -> str:
    flags = payload[13]
    names = []
    if flags & 0x01:
        names.append("F")
    if flags & 0x02:
        names.append("S")
    if flags & 0x04:
        names.append("R")
    if flags & 0x08:
        names.append("P")
    if flags & 0x10:
        names.append("A")
    if flags & 0x20:
        names.append("U")
    if flags & 0x40:
        names.append("E")
    if flags & 0x80:
        names.append("C")
    if payload[12] & 0x01:
        names.append("N")

    notation = "".join(name for name in names if name != "A")
    if flags & 0x10:
        notation += "."
    if not notation:
        notation = "."
    return "[{}]".format(notation) #, "[{}]".format(notation)


def parse_tcp(payload: bytes, result: PacketResult) -> bool:
    if len(payload) < 20:
        result.verbose.append("TCP: <truncated>")
        return False

    sport, dport, seq, ack = struct.unpack_from("!HHII", payload, 0)
    header_len = (payload[12] >> 4) * 4
    if header_len < 20 or header_len > len(payload):
        result.verbose.append("TCP: <truncated>")
        return False

    flags = tcp_flags(payload)
    window = struct.unpack_from("!H", payload, 14)[0]
    checksum = struct.unpack_from("!H", payload, 16)[0]

    result.summary_proto = "TCP"
    result.src = endpoint(result.src_ip or "?", sport)
    result.dst = endpoint(result.dst_ip or "?", dport)
    result.info = flags
    result.proto = "TCP"
    result.src_port = sport
    result.dst_port = dport
    result.verbose.append(
        "TCP: sport={} dport={} seq={} ack={} flags={} win={} cksum=0x{:04x}".format(
            sport, dport, seq, ack, flags, window, checksum
        )
    )
    return True


def parse_udp(payload: bytes, result: PacketResult) -> bool:
    if len(payload) < 8:
        result.verbose.append("UDP: <truncated>")
        return False

    sport, dport, udp_len, checksum = struct.unpack_from("!HHHH", payload, 0)
    result.summary_proto = "UDP"
    result.src = endpoint(result.src_ip or "?", sport)
    result.dst = endpoint(result.dst_ip or "?", dport)
    result.proto = "UDP"
    result.src_port = sport
    result.dst_port = dport
    result.verbose.append(
        "UDP: sport={} dport={} len={} cksum=0x{:04x}".format(
            sport, dport, udp_len, checksum
        )
    )
    return True


def parse_l4(proto_number: int, payload: bytes, result: PacketResult) -> None:
    if proto_number == 6:
        parse_tcp(payload, result)
    elif proto_number == 17:
        parse_udp(payload, result)


def parse_ipv4(frame: bytes, offset: int, result: PacketResult) -> None:
    if len(frame) < offset + 20:
        result.summary_proto = "IPv4"
        result.verbose.append("IPv4: <truncated>")
        return

    version_ihl = frame[offset]
    ihl = (version_ihl & 0x0F) * 4
    if version_ihl >> 4 != 4 or ihl < 20 or len(frame) < offset + ihl:
        result.summary_proto = "IPv4"
        result.verbose.append("IPv4: <truncated>")
        return

    total_len = struct.unpack_from("!H", frame, offset + 2)[0]
    ident = struct.unpack_from("!H", frame, offset + 4)[0]
    frag_field = struct.unpack_from("!H", frame, offset + 6)[0]
    ttl = frame[offset + 8]
    proto = frame[offset + 9]
    checksum = struct.unpack_from("!H", frame, offset + 10)[0]
    src_ip = str(ipaddress.ip_address(frame[offset + 12:offset + 16]))
    dst_ip = str(ipaddress.ip_address(frame[offset + 16:offset + 20]))

    flag_bits = frag_field >> 13
    flags = []
    if flag_bits & 0x02:
        flags.append("DF")
    if flag_bits & 0x01:
        flags.append("MF")
    flags_text = ",".join(flags) if flags else "none"
    fragment_offset = frag_field & 0x1FFF

    result.ip_version = 4
    result.src_ip = src_ip
    result.dst_ip = dst_ip
    result.src = src_ip
    result.dst = dst_ip
    result.summary_proto = "IPv4(proto={})".format(proto)
    result.verbose.append(
        "IPv4: src={} dst={} ttl={} proto={} len={} id=0x{:04x} "
        "flags={} frag={} cksum=0x{:04x}".format(
            src_ip, dst_ip, ttl, proto, total_len, ident,
            flags_text, fragment_offset, checksum
        )
    )

    if total_len < ihl:
        result.verbose.append("IPv4: <invalid length>")
        return

    ip_end = offset + total_len
    complete = len(frame) >= ip_end
    payload = frame[offset + ihl:min(ip_end, len(frame))]
    if not complete or fragment_offset != 0:
        return

    parse_l4(proto, payload, result)


def parse_ipv6(frame: bytes, offset: int, result: PacketResult) -> None:
    if len(frame) < offset + 40:
        result.summary_proto = "IPv6"
        result.verbose.append("IPv6: <truncated>")
        return

    first_word = struct.unpack_from("!I", frame, offset)[0]
    payload_len = struct.unpack_from("!H", frame, offset + 4)[0]
    next_header = frame[offset + 6]
    hop_limit = frame[offset + 7]
    src_ip = str(ipaddress.ip_address(frame[offset + 8:offset + 24]))
    dst_ip = str(ipaddress.ip_address(frame[offset + 24:offset + 40]))
    flow_label = first_word & 0x000FFFFF

    result.ip_version = 6
    result.src_ip = src_ip
    result.dst_ip = dst_ip
    result.src = src_ip
    result.dst = dst_ip
    result.summary_proto = "IPv6(nh={})".format(next_header)
    result.verbose.append(
        "IPv6: src={} dst={} hop_limit={} next_header={} "
        "payload_len={} flow_label=0x{:05x}".format(
            src_ip, dst_ip, hop_limit, next_header, payload_len, flow_label
        )
    )

    payload_start = offset + 40
    payload_end = payload_start + payload_len
    if payload_len == 0 or len(frame) < payload_end:
        return

    payload = frame[payload_start:payload_end]
    parse_l4(next_header, payload, result)


def parse_frame(frame: bytes) -> PacketResult:
    if len(frame) < 14:
        return PacketResult(
            summary_proto="ETH",
            src="?",
            dst="?",
            verbose=["Ethernet: <truncated>"],
        )

    dst_mac = mac_address(frame[0:6])
    src_mac = mac_address(frame[6:12])
    eth_type = struct.unpack_from("!H", frame, 12)[0]
    result = PacketResult(
        summary_proto="ETH(type=0x{:04x})".format(eth_type),
        src=src_mac,
        dst=dst_mac,
        verbose=[
            "Ethernet: src={} dst={} type=0x{:04x}".format(
                src_mac, dst_mac, eth_type
            )
        ],
    )

    offset = 14
    while eth_type in VLAN_TYPES:
        if len(frame) < offset + 4:
            result.summary_proto = "ETH(type=0x{:04x})".format(eth_type)
            return result
        eth_type = struct.unpack_from("!H", frame, offset + 2)[0]
        offset += 4

    if eth_type == 0x0800:
        parse_ipv4(frame, offset, result)
    elif eth_type == 0x86DD:
        parse_ipv6(frame, offset, result)
    else:
        result.summary_proto = "ETH(type=0x{:04x})".format(eth_type)

    return result


def simple_filter(packet: PacketResult, proto: str | None,
                  host: ipaddress._BaseAddress | None,
                  port: int | None) -> bool:
    if proto == "tcp" and packet.proto != "TCP":
        return False
    if proto == "udp" and packet.proto != "UDP":
        return False
    if host is not None:
        addresses = []
        if packet.src_ip is not None:
            addresses.append(ipaddress.ip_address(packet.src_ip))
        if packet.dst_ip is not None:
            addresses.append(ipaddress.ip_address(packet.dst_ip))
        if host not in addresses:
            return False
    if port is not None and port not in {packet.src_port, packet.dst_port}:
        return False
    return True


def format_timestamp(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp).strftime("%H:%M:%S.%f")


def format_hex(frame: bytes) -> List[str]:
    lines = []
    for offset in range(0, len(frame), 16):
        chunk = frame[offset:offset + 16]
        left = " ".join("{:02x}".format(byte) for byte in chunk[:8])
        right = " ".join("{:02x}".format(byte) for byte in chunk[8:])
        hex_text = left + ("  " if right else "") + right
        ascii_text = "".join(
            chr(byte) if 32 <= byte <= 126 else "." for byte in chunk
        )
        lines.append("{:04x}  {:<48}  {}".format(offset, hex_text, ascii_text))
    return lines


def open_raw_sockets(ifaces: List[str]) -> Tuple[List[socket.socket], Dict[socket.socket, str]]:
    sockets = []
    interface_by_socket = {} # ключ - сокет, значние - имя нтерфейса
    try:
        for iface in ifaces:
            capture_socket = socket.socket(
                socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL) 
                # работаем на уровне сетевого интерфейса
                # Ядро отдает пакеты всех протоколов, а не только IP (все EtherType)
                # Функция htons = host to network short переставляет байты в 00 03, как ждёт ядро
            )
            capture_socket.bind((iface, 0)) 
            # а канальном уровне задаем адрес через имя инт-са 
            # и id протокола, чтобы собирать пакеты только от iface
            capture_socket.setblocking(False)
            # сразу возвращает то, что есть; если пакетов нет, бросает BlockingIOError
            sockets.append(capture_socket)
            interface_by_socket[capture_socket] = iface
    except OSError as error:
        for capture_socket in sockets:
            capture_socket.close()
        raise RuntimeError(f"cannot capture on interface {ifaces[len(sockets)]}: {error}")
    return sockets, interface_by_socket


def run_capture(ifaces: List[str], count: int, verbose: bool, hex_dump: bool,
                proto: str | None, host: ipaddress._BaseAddress | None,
                port: int | None) -> None:
    sockets, interface_by_socket = open_raw_sockets(ifaces)
    matched = 0
    try:
        while count == 0 or matched < count:
            ready, _, _ = select.select(sockets, [], [], 1.0)
            # сокеты с непрочитанными пакетами (сокеты для проверки на запись и ошибки опускаем)
            for capture_socket in ready:
                try:
                    frame, _ = capture_socket.recvfrom(65535)
                    # сохраняем байты перехваченного пакета 
                except BlockingIOError:
                    continue

                capture_time = time.time()
                packet = parse_frame(frame)
                if not simple_filter(packet, proto, host, port):
                    continue

                iface = interface_by_socket[capture_socket]
                info = f" {packet.info}" if packet.info else ""
                summary = (
                    f"{format_timestamp(capture_time)} {iface} {packet.summary_proto} "
                    f"{packet.src} > {packet.dst} {len(frame)}{info}"
                )

                print(summary, flush=True)
                if verbose:
                    for line in packet.verbose:
                        print(f"    {line}", flush=True)
                if hex_dump:
                    for line in format_hex(frame):
                        print(line, flush=True)

                matched += 1
                if count != 0 and matched >= count:
                    return
    except KeyboardInterrupt:
        return
    finally:
        for capture_socket in sockets:
            capture_socket.close()


def ip_address(value: str) -> ipaddress._BaseAddress:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid IP address {value}")


def port_number(value: str) -> int:
    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid port {value}")
    if port < 0 or port > 65535:
        raise argparse.ArgumentTypeError(f"port out of range {value}")
    return port


def positive_count(value: str) -> int:
    try:
        count = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid packet count {value}")
    if count <= 0:
        raise argparse.ArgumentTypeError("packet count must be positive")
    return count


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sniffer",
        usage="sniffer [OPTIONS] -i IFACE",
    )
    parser.add_argument(
        "-i", dest="interfaces", action="append", required=True,
        metavar="IFACE", help="интерфейс для прослушивания (repeatable)",
    )
    parser.add_argument("-c", type=positive_count, default=0, metavar="N",
                        help="stop after N matching packets")
    parser.add_argument("-v", action="store_true", help="показать декодированные поля заголовка")
    parser.add_argument("-x", action="store_true", help="показать шестнадцатеричный дамп пакета")
    parser.add_argument("--proto", choices=("tcp", "udp"), help="фильтрация по протоколу")
    parser.add_argument("--host", type=ip_address, help="фильтровать по IP-адресу источника или назначения")
    parser.add_argument("--port", type=port_number, help="фильтровать по порту источника или назначения")
    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        run_capture(
            args.interfaces,
            args.c,
            args.v,
            args.x,
            args.proto,
            args.host,
            args.port,
        )
    except (OSError, RuntimeError) as error:
        print(f"sniffer: {error}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
