import random
import time
import threading
import socket
from flask import Flask, request
from pyrad.server import Server, RemoteHost
from pyrad.dictionary import Dictionary
from pyrad.packet import AccessRequest, AccessAccept, AccessChallenge

# =========================
# CONFIGURATION
# =========================
GMAIL_USER = 'karthickv28042000@gmail.com'
GMAIL_PASS = 'ekfl qsrf kxmk pigk'  # Use Gmail App Password
OTP_EXPIRY = 300  # seconds
RADIUS_AUTH_PORT = 18121  # Changed port to avoid conflict on Windows
SHARED_SECRET = b'Bizzhub@321'
ARUBA_IP = '10.2.6.5'  # Replace with your AP IP
# =========================

# =========================
# OTP STORE
# =========================
otp_store = {}

# Thread to clean expired OTPs
def cleanup_otps():
    while True:
        now = time.time()
        expired = [user for user, data in otp_store.items() if now - data['time'] > OTP_EXPIRY]
        for user in expired:
            print(f"[INFO] OTP for {user} expired.")
            del otp_store[user]
        time.sleep(30)

threading.Thread(target=cleanup_otps, daemon=True).start()

# =========================
# SEND OTP FUNCTION (For now prints OTP; replace with email send if needed)
# =========================
def send_otp(to_email, otp):
    # For testing, just print OTP
    print(f"[INFO] OTP for {to_email}: {otp}")
    # You can add your Gmail SMTP sending code here if needed

# =========================
# RADIUS SERVER
# =========================
class OTPRadiusServer(Server):
    def HandleAuthPacket(self, pkt):
        username = pkt['User-Name'][0].decode()
        print(f"[INFO] Access request for: {username}")

        if username in otp_store:
            otp_received = pkt['User-Password'][0].decode()
            if otp_received == otp_store[username]['otp']:
                reply = self.CreateReplyPacket(pkt, AccessAccept)
                print(f"[INFO] OTP correct for {username}. Access granted.")
                del otp_store[username]
                self.SendReplyPacket(pkt.fd, reply)
            else:
                reply = self.CreateReplyPacket(pkt, AccessChallenge)
                reply["Reply-Message"] = "Invalid OTP. Please check your email."
                print(f"[WARN] Invalid OTP for {username}.")
                self.SendReplyPacket(pkt.fd, reply)
        else:
            otp = str(random.randint(100000, 999999))
            otp_store[username] = {'otp': otp, 'time': time.time()}
            send_otp(username, otp)
            reply = self.CreateReplyPacket(pkt, AccessChallenge)
            reply["Reply-Message"] = "OTP sent to your email. Enter it to login."
            self.SendReplyPacket(pkt.fd, reply)
            print(f"[INFO] OTP generated for {username}: {otp}")

def run_radius_server():
    srv = OTPRadiusServer(dict=Dictionary("dictionary"))
    srv.BindToAddress("0.0.0.0")
    srv.AuthPort = RADIUS_AUTH_PORT

    host_ap = RemoteHost("ArubaAP", ARUBA_IP, SHARED_SECRET, "localhost")
    srv.hosts[ARUBA_IP] = host_ap

    print(f"[INFO] RADIUS OTP server running on port {RADIUS_AUTH_PORT}...")
    srv.Run()

# =========================
# FLASK WEB PORTAL
# =========================
app = Flask(__name__)
web_otp_store = {}  # separate store for web portal testing

@app.route('/')
def home():
    return '''
        <h2>Enter your email to get OTP</h2>
        <form method="post" action="/send_otp">
            <input type="email" name="email" placeholder="Enter email" required>
            <button type="submit">Send OTP</button>
        </form>
    '''

@app.route('/send_otp', methods=['POST'])
def send_otp_web():
    email = request.form['email']
    otp = str(random.randint(100000, 999999))
    web_otp_store[email] = otp
    send_otp(email, otp)  # prints OTP to console
    return f'''
        <p>OTP sent to {email}. Please check your inbox.</p>
        <form method="post" action="/verify_otp">
            <input type="hidden" name="email" value="{email}">
            <input type="text" name="otp" placeholder="Enter OTP" required>
            <button type="submit">Verify OTP</button>
        </form>
    '''

@app.route('/verify_otp', methods=['POST'])
def verify_otp_web():
    email = request.form['email']
    entered_otp = request.form['otp']
    if email in web_otp_store and web_otp_store[email] == entered_otp:
        return f"<h3>✅ OTP verified successfully for {email}!</h3>"
    else:
        return f"<h3>❌ Invalid OTP for {email}. Try again.</h3>"

# =========================
# RUN BOTH THREADS
# =========================
if __name__ == '__main__':
    threading.Thread(target=run_radius_server, daemon=True).start()
    print("[INFO] OTP Web Portal running on http://0.0.0.0:8080")
    app.run(host='0.0.0.0', port=8080)
