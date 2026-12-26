# Import some POX stuff
from pox.core import core                       # Main POX object
import pox.openflow.libopenflow_01 as of        # OpenFlow 1.0 library
from pox.lib.addresses import EthAddr, IPAddr   # Address types
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.arp import arp
from pox.lib.packet.ipv4 import ipv4

from collections import deque

log = core.getLogger()
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
RESET = "\033[0m"


def log_color(color, msg):
    log.info(f"{color}{msg}{RESET}")


PRIVATE_SUBNET = IPAddr("192.168.1.0")      # Red interna
PRIVATE_MASK = 24                           # Máscara de la red interna
PRIVATE_IP = IPAddr("192.168.1.254")        # IP del router en la red privada
PUBLIC_IP = IPAddr("200.0.0.254")           # IP del router en la red pública
PUBLIC_MAC = EthAddr("00:00:00:aa:aa:aa")   # MAC del router hacia la red pública
PRIVATE_MAC = EthAddr("00:00:00:bb:bb:bb")  # MAC del router hacia la red privada
PUBLIC_PORT = 1                             # Puerto del switch conectado a la red pública
MIN_PORT = 1024                             # Puerto mínimo a ser asignado en traducción NAT
MAX_PORT = 65535                            # Puerto máximo a ser asignado en traducción NAT

PROTO_NAME = {
    ipv4.TCP_PROTOCOL: "TCP",
    ipv4.UDP_PROTOCOL: "UDP",
}

class ProtoRouter(object):
    def __init__(self, connection):
        self.connection = connection
        connection.addListeners(self)

        self.arp_table = {}
        self.pending_mac = {}

        self.nat_table = {}
        self.available_nat_ports = {
            ipv4.TCP_PROTOCOL: deque(range(MIN_PORT, MAX_PORT + 1)),
            ipv4.UDP_PROTOCOL: deque(range(MIN_PORT, MAX_PORT + 1)),
        }

    def _handle_PacketIn(self, event):
        if not event.parsed.parsed:
            log.warning("[DROP] PacketIn con trama no reconocida. POX no pudo decodificar el paquete.")
            return

        if event.parsed.type == ethernet.IP_TYPE:
            log_color(
                YELLOW, f"RECIBIDO IP: {event.parsed.payload.srcip} → {event.parsed.payload.dstip} | "
                        f"MAC: {event.parsed.src} → {event.parsed.dst} | In Port: {event.port}")

            self._handle_ip(event)
        elif event.parsed.type == ethernet.ARP_TYPE:
            self._handle_arp(event)
        else:
            log_color(YELLOW, f"Paquete ignorado: protocolo distinto de IPv4 y ARP.")

    def _handle_arp(self, event):
        packet = event.parsed
        arp_pkt = packet.payload

        self.arp_table[arp_pkt.protosrc] = arp_pkt.hwsrc

        log_color(GREEN, f"ARP: {arp_pkt.protosrc} → {arp_pkt.hwsrc}")

        if arp_pkt.opcode == arp.REQUEST:
            self._handle_arp_request(event)
        elif arp_pkt.opcode == arp.REPLY:
            self._handle_arp_reply(event)
        else:
            log_color(YELLOW, f"Paquete ignorado: codigo ARP distinto de REQUEST y REPLY.")

    def _handle_arp_request(self, event):
        packet = event.parsed
        arp_pkt = packet.payload
        in_port = event.port

        log_color(
            RED, f"RECIBIDO ARP REQUEST: {arp_pkt.protosrc} → {arp_pkt.protodst} | "
                 f"MAC: {arp_pkt.hwsrc} → {arp_pkt.hwdst} | In Port: {in_port}")

        if arp_pkt.protodst == PRIVATE_IP:
            self._send_arp_reply(event, PRIVATE_MAC)
        elif arp_pkt.protodst == PUBLIC_IP:
            self._send_arp_reply(event, PUBLIC_MAC)
        else:
            log_color(YELLOW, f"Paquete ARP ignorado: IP no reconocida")

    def _handle_arp_reply(self, event):
        packet = event.parsed
        arp_pkt = packet.payload
        in_port = event.port

        log_color(
            RED, f"RECIBIDO ARP REPLY: {arp_pkt.protosrc} → {arp_pkt.protodst} | "
                 f"MAC: {arp_pkt.hwsrc} → {arp_pkt.hwdst} | In Port: {in_port}")

        for event in self.pending_mac.pop(arp_pkt.protosrc, []):
            log_color(GREEN, f"RETRY IP: {event.parsed.payload.srcip} → {event.parsed.payload.dstip} | "
                             f"MAC: {event.parsed.src} → {event.parsed.dst} | In Port: {event.port}")

            self._handle_ip(event)

    def _send_arp_reply(self, event, src_mac):
        packet = event.parsed
        arp_pkt = packet.payload
        in_port = event.port

        self._send_arp(arp.REPLY,
                       src_mac,
                       arp_pkt.hwsrc,
                       arp_pkt.protodst,
                       arp_pkt.protosrc,
                       packet.src,
                       in_port)

        log_color(CYAN,
                  f"ENVIANDO ARP REPLY: {arp_pkt.protodst} → {arp_pkt.protosrc} | MAC: {src_mac} → {arp_pkt.hwsrc} | Out Port: {in_port}")

    def _send_arp_request(self, dst_ip, src_ip, src_mac, out_port):
        self._send_arp(arp.REQUEST,
                       src_mac,
                       EthAddr("00:00:00:00:00:00"),
                       src_ip,
                       dst_ip,
                       EthAddr("ff:ff:ff:ff:ff:ff"),
                       out_port)

        log_color(CYAN,
                  f"ENVIANDO ARP REQUEST: {src_ip} → {dst_ip} | MAC: {src_mac} → 00:00:00:00:00:00 | Out Port: {out_port}")

    def _send_arp(self, opcode, src_mac, arp_dst_mac, src_ip, dst_ip, eth_dst_mac, out_port):
        arp_pkt = self._arp_pkt(opcode, src_mac, arp_dst_mac, src_ip, dst_ip)

        eth_pkt = self._eth_pkt(ethernet.ARP_TYPE, src_mac, eth_dst_mac, arp_pkt)

        self._send_msg(eth_pkt.pack(), out_port)

    @staticmethod
    def _arp_pkt(opcode, src_mac, dst_mac, src_ip, dst_ip):
        arp_pkt = arp()
        arp_pkt.opcode = opcode
        arp_pkt.hwsrc = src_mac
        arp_pkt.hwdst = dst_mac
        arp_pkt.protosrc = src_ip
        arp_pkt.protodst = dst_ip

        return arp_pkt

    @staticmethod
    def _eth_pkt(eth_type, src_mac, dst_mac, payload):
        eth = ethernet()
        eth.type = eth_type
        eth.src = src_mac
        eth.dst = dst_mac
        eth.payload = payload

        return eth

    def _send_msg(self, data, out_port):
        msg = of.ofp_packet_out()
        msg.data = data
        msg.actions.append(of.ofp_action_output(port=out_port))
        self.connection.send(msg)

    def _handle_ip(self, event):
        packet = event.parsed
        ip_pkt = packet.payload

        if ip_pkt.srcip.inNetwork(PRIVATE_SUBNET, PRIVATE_MASK):
            log_color(GREEN, f"MATCH: {ip_pkt.srcip} pertenece a la red privada {PRIVATE_SUBNET}/{PRIVATE_MASK}")

            self._handle_private_ip(event)
        else:
            log_color(RED, f"NO MATCH: {ip_pkt.srcip} no pertenece a {PRIVATE_SUBNET}/{PRIVATE_MASK}")

    def _handle_private_ip(self, event):
        packet = event.parsed
        ip_pkt = packet.payload
        in_port = event.port

        dst_mac = self.arp_table.get(ip_pkt.dstip)

        if dst_mac is None:
            log_color(RED, f"MAC desconocida para {ip_pkt.dstip}")

            if ip_pkt.dstip not in self.pending_mac:
                self._send_arp_request(ip_pkt.dstip, PUBLIC_IP, PUBLIC_MAC, PUBLIC_PORT)

            self.pending_mac.setdefault(ip_pkt.dstip, []).append(event)
            return

        nat_allocation = self._nat_translation(ip_pkt)

        if nat_allocation is None:
            return

        pub_ip, pub_tp_port = nat_allocation

        # Instalar Flujo Saliente
        self._add_flow(False,
                       ip_pkt.srcip,
                       ip_pkt.dstip,
                       in_port,
                       ip_pkt.protocol,
                       ip_pkt.next.srcport,
                       ip_pkt.next.dstport,
                       PUBLIC_MAC,
                       dst_mac,
                       pub_ip,
                       pub_tp_port,
                       PUBLIC_PORT)

        # Instalar Flujo Entrante (para respuesta)
        self._add_flow(True,
                       ip_pkt.dstip,
                       pub_ip,
                       PUBLIC_PORT,
                       ip_pkt.protocol,
                       ip_pkt.next.dstport,
                       pub_tp_port,
                       PRIVATE_MAC,
                       packet.src,
                       ip_pkt.srcip,
                       ip_pkt.next.srcport,
                       in_port)

        self._send_ip(packet, dst_mac, pub_ip, pub_tp_port)

    def _nat_translation(self, ip_pkt):
        protocol = ip_pkt.protocol

        if protocol not in (ipv4.TCP_PROTOCOL, ipv4.UDP_PROTOCOL):
            log_color(GREEN, f"Protocol [{PROTO_NAME.get(protocol, protocol)}] not supported by NAT")
            return None

        priv_ip, priv_tp_port = ip_pkt.srcip, ip_pkt.next.srcport

        if (protocol, priv_ip, priv_tp_port) in self.nat_table:
            return self.nat_table[(protocol, priv_ip, priv_tp_port)]

        if not self.available_nat_ports[protocol]:
            log_color(RED, f"No hay puertos NAT disponibles para {PROTO_NAME.get(protocol, protocol)}, rechazo paquete")
            return None

        pub_ip = PUBLIC_IP
        pub_port = self.available_nat_ports[protocol].pop()

        self.nat_table[(protocol, priv_ip, priv_tp_port)] = pub_ip, pub_port

        log_color(CYAN, f"NAT: {ip_pkt.srcip}:{ip_pkt.next.srcport} → {pub_ip}:{pub_port} ({PROTO_NAME.get(protocol, protocol)})")

        return pub_ip, pub_port

    def _add_flow(self, incoming, src_ip, dst_ip, in_port, protocol, src_port, dst_port, src_mac, dst_mac, action_ip, action_port, out_port):
        fm = of.ofp_flow_mod()
        fm.idle_timeout = 30
        fm.flags = of.OFPFF_SEND_FLOW_REM

        self._add_match(fm, src_ip, dst_ip, in_port, protocol, src_port, dst_port)

        self._add_actions(fm, incoming, src_mac, dst_mac, action_ip, action_port, out_port)

        self.connection.send(fm)

    def _handle_FlowRemoved(self, event):
        match = event.ofp.match

        if match.dl_type != 0x800:
            return

        if match.in_port == PUBLIC_PORT:
            return

        key = (match.nw_proto, match.nw_src, match.tp_src)

        if key not in self.nat_table:
            return

        _, pub_port = self.nat_table.pop(key)
        self.available_nat_ports[match.nw_proto].append(pub_port)

        log_color(CYAN, f"FlowRemoved: libero puerto NAT {pub_port} para {match.nw_src}:{match.tp_src} ({PROTO_NAME.get(match.nw_proto, match.nw_proto)})")

    @staticmethod
    def _add_match(fm, src_ip, dst_ip, in_port, protocol, src_port, dst_port):
        fm.match.nw_src = src_ip
        fm.match.nw_dst = dst_ip
        fm.match.dl_type = 0x800  # IPv4
        fm.match.in_port = in_port
        fm.match.nw_proto = protocol
        fm.match.tp_src = src_port
        fm.match.tp_dst = dst_port

    @staticmethod
    def _add_actions(fm, incoming, src_mac, dst_mac, ip, port, out_port):
        fm.actions.append(of.ofp_action_dl_addr.set_src(src_mac))
        fm.actions.append(of.ofp_action_dl_addr.set_dst(dst_mac))

        if incoming:
            fm.actions.append(of.ofp_action_nw_addr.set_dst(ip))
            fm.actions.append(of.ofp_action_tp_port.set_dst(port))
        else:
            fm.actions.append(of.ofp_action_nw_addr.set_src(ip))
            fm.actions.append(of.ofp_action_tp_port.set_src(port))

        fm.actions.append(of.ofp_action_output(port=out_port))

    def _send_ip(self, packet, dst_mac, src_ip, src_port):
        packet.src = PUBLIC_MAC
        packet.dst = dst_mac
        packet.payload.srcip = src_ip
        packet.payload.next.srcport = src_port

        self._send_msg(packet.pack(), PUBLIC_PORT)

        log_color(CYAN,
                  f"ENVIANDO IP: {packet.payload.srcip} → {packet.payload.dstip} | MAC: {packet.src} → {packet.dst} | Out Port: {PUBLIC_PORT}")

def launch():

    def start_switch(event):
        log_color(YELLOW, f"Iniciando ProtoRouter para Switch {event.connection.dpid}")
        ProtoRouter(event.connection)

    core.openflow.addListenerByName("ConnectionUp", start_switch)
