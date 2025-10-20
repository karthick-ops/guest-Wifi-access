import random
import time
import threading
import smtplib
import socket
import select
import logging
from email.mime.text import MIMEText
from pyrad import packet
from pyrad.dictionary import Dictionary

# ======= Configuration =======
GMAIL_USER = 'karthickv28042000@gmail.com'
GMAIL_PASS = 'ekfl qsrf kxmk pigk'  # Use Gmail App Password
OTP_EXPIRY = 300  # seconds (5 minutes)
RADIUS_AUTH_PORT = 1812
SHARED_SECRET = b'Bizzhub@321'
ARUBA_IP = '10.2.6.5' 
# ============================

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("radius_otp")

# OTP store (username -> {'otp': x, 'time': y})
otp_store = {}

# Background cleanup thread
def cleanup_otps():
    while True:
        now = time.time()
        expired = [user for user, data in otp_store.items() if now - data['time'] > OTP_EXPIRY]
        for user in expired:
            logger.info(f"OTP for {user} expired.")
            del otp_store[user]
        time.sleep(30)

threading.Thread(target=cleanup_otps, daemon=True).start()

# Send OTP via Gmail
def send_otp(to_email, otp):
    try:
        msg = MIMEText(f"Your WiFi OTP is: {otp}")
        msg['Subject'] = 'Guest WiFi OTP'
        msg['From'] = GMAIL_USER
        msg['To'] = to_email

        with smtplib.SMTP_SSL('smtp.gmail.com', 465) as server:
            server.login(GMAIL_USER, GMAIL_PASS)
            server.send_message(msg)
        logger.info(f"OTP sent to {to_email}: {otp}")
    except Exception as e:
        logger.error(f"Failed to send OTP to {to_email}: {e}")

# ----------- Custom RADIUS Server (Windows Compatible) -----------
class RemoteHost:
    def __init__(self, name, address, secret, shortname):
        self.name = name
        self.address = address
        self.secret = secret
        self.shortname = shortname


class Server:
    MaxPacketSize = 8192

    def __init__(self, addresses=["0.0.0.0"], authport=1812, dict=None):
        self.dict = dict
        self.authport = authport
        self.hosts = {}
        self.authfds = []
        for addr in addresses:
            self.BindToAddress(addr)

    def BindToAddress(self, addr):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((addr, self.authport))
        self.authfds.append(s)

    def CreateAuthPacket(self, **args):
        return packet.AuthPacket(dict=self.dict, **args)

    def CreateReplyPacket(self, pkt, code):
        reply = pkt.CreateReply()
        reply.code = code
        reply.source = pkt.source
        return reply

    def SendReplyPacket(self, fd, pkt):
        fd.sendto(pkt.RequestPacket(), pkt.source)

    def _GrabPacket(self, pktgen, fd):
        data, source = fd.recvfrom(self.MaxPacketSize)
        pkt = pktgen(packet=data)
        pkt.source = source
        pkt.fd = fd
        return pkt

    def Run(self):
        logger.info("RADIUS OTP server is running...")
        fdmap = {fd.fileno(): fd for fd in self.authfds}

        while True:
            # Use select.select() (works on Windows)
            rlist, _, _ = select.select(list(fdmap.values()), [], [], 1.0)
            for fd in rlist:
                try:
                    pkt = self._GrabPacket(lambda data: self.CreateAuthPacket(packet=data), fd)
                    self.HandleAuthPacket(pkt)
                except Exception as e:
                    logger.warning(f"Error processing packet: {e}")

    def HandleAuthPacket(self, pkt):
        pass  # overridden in subclass


# ----------- OTP Logic -----------
class OTPRadiusServer(Server):
    def HandleAuthPacket(self, pkt):
        username = pkt['User-Name'][0].decode()
        logger.info(f"Access request for: {username}")

        if username in otp_store:
            otp_received = pkt['User-Password'][0].decode()
            if otp_received == otp_store[username]['otp']:
                reply = self.CreateReplyPacket(pkt, packet.AccessAccept)
                logger.info(f"OTP correct for {username}. Access granted.")
                del otp_store[username]
                self.SendReplyPacket(pkt.fd, reply)
            else:
                reply = self.CreateReplyPacket(pkt, packet.AccessChallenge)
                reply["Reply-Message"] = "Invalid OTP. Please check your email."
                logger.warning(f"Invalid OTP for {username}.")
                self.SendReplyPacket(pkt.fd, reply)
        else:
            otp = str(random.randint(100000, 999999))
            otp_store[username] = {'otp': otp, 'time': time.time()}
            send_otp(username, otp)
            reply = self.CreateReplyPacket(pkt, packet.AccessChallenge)
            reply["Reply-Message"] = "OTP sent to your email. Enter it to login."
            self.SendReplyPacket(pkt.fd, reply)
            logger.info(f"OTP generated for {username}: {otp}")

# ----------- Setup and Start Server -----------
srv = OTPRadiusServer(dict=Dictionary("dictionary"))
srv.BindToAddress("0.0.0.0")
srv.AuthPort = RADIUS_AUTH_PORT

# Add Aruba AP as client
host = RemoteHost("ArubaAP", ARUBA_IP, SHARED_SECRET, "localhost")
srv.hosts[ARUBA_IP] = host

logger.info("RADIUS OTP server starting...")
srv.Run()
