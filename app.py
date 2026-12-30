import warnings
warnings.filterwarnings('ignore')
from flask import Flask, request, jsonify, render_template, redirect, url_for
import joblib
import sqlite3

import numpy as np
from werkzeug.security import generate_password_hash, check_password_hash
import re

app = Flask(__name__)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/home')
def home():
    return render_template('home.html')

@app.route('/home1')
def home1():
    return render_template('home1.html')

@app.route('/home2')
def home2():
    return render_template('home2.html')

@app.route('/home3')
def home3():
    return render_template('home3.html')

@app.route('/about1')
def about1():
    return render_template('about1.html')

@app.route('/about2')
def about2():
    return render_template('about2.html')

@app.route('/about3')
def about3():
    return render_template('about3.html')


@app.route('/logon')
def logon():
    return render_template('signup.html')

@app.route('/login')
def login():
    return render_template('signin.html')




@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "GET":
        return render_template("signup.html")
    else:
        username = request.form.get('user','')
        name = request.form.get('name','')
        email = request.form.get('email','')
        number = request.form.get('mobile','')
        password = request.form.get('password','')

        # Server-side validation
        username_pattern = r'^(?=.*[a-z])(?=.*[A-Z]).{6,}$'
        name_pattern = r'^[A-Za-z ]{3,}$'
        email_pattern = r'^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$'
        mobile_pattern = r'^[6-9][0-9]{9}$'
        password_pattern = r'^(?=.*\d)(?=.*[a-z])(?=.*[A-Z]).{8,}$'

        if not re.match(username_pattern, username):
            return render_template("signup.html", message="Username must be at least 6 characters, with both uppercase and lowercase letters.")
        if not re.match(name_pattern, name):
            return render_template("signup.html", message="Full Name must be at least 3 letters, only letters and spaces allowed.")
        if not re.match(email_pattern, email):
            return render_template("signup.html", message="Enter a valid email address.")
        if not re.match(mobile_pattern, number):
            return render_template("signup.html", message="Mobile must start with 6-9 and be 10 digits.")
        if not re.match(password_pattern, password):
            return render_template("signup.html", message="Password must be at least 8 characters, with an uppercase letter, a number, and a lowercase letter.")

        con = sqlite3.connect('signup.db')
        cur = con.cursor()
        cur.execute("SELECT 1 FROM info WHERE user = ?", (username,))
        if cur.fetchone():
            con.close()
            return render_template("signup.html", message="Username already exists. Please choose another.")
        # Store password as plain text (not recommended for production)
        cur.execute("insert into `info` (`user`,`name`, `email`,`mobile`,`password`) VALUES (?, ?, ?, ?, ?)",(username,name,email,number,password))
        con.commit()
        con.close()
        return redirect(url_for('login'))

@app.route("/signin", methods=["GET", "POST"])
def signin():
    if request.method == "GET":
        return render_template("signin.html")
    else:
        mail1 = request.form.get('user','')
        password1 = request.form.get('password','')
        con = sqlite3.connect('signup.db')
        cur = con.cursor()
        cur.execute("select `user`, `password` from info where `user` = ? AND `password` = ?",(mail1,password1,))
        data = cur.fetchone()

        if data == None:
            return render_template("signin.html", message="Invalid username or password.")    

        elif mail1 == 'admin' and password1 == 'admin':
            return render_template("home.html")

        elif mail1 == str(data[0]) and password1 == str(data[1]):
            return render_template("home.html")
        else:
            return render_template("signin.html", message="Invalid username or password.")


@app.route('/predict',methods=['POST'])
def predict():
    int_features= [float(x) for x in request.form.values()]
    print(int_features,len(int_features))
    final4=[np.array(int_features)]
    model = joblib.load('models/edgeiiot/model.sav')
    predict = int(model.predict(final4))
    print(f"predict: {predict}")

    attack_icon = None
    attack_type = None
    attack_info = None
    recommendation = None

    if predict == 0:
        attack_icon = "🛡️"
        attack_type = "DDoS_ICMP"
        attack_info = "ICMP-based Distributed Denial of Service attacks flood the target with ICMP packets, overwhelming network resources."
        recommendation = "Block ICMP traffic from suspicious sources and monitor network traffic for unusual spikes."
    elif predict == 1:
        attack_icon = "🛡️"
        attack_type = "DDoS_TCP"
        attack_info = "TCP-based DDoS attacks exploit the TCP protocol to exhaust server resources and disrupt services."
        recommendation = "Implement SYN cookies, use firewalls, and monitor for abnormal TCP connection attempts."
    elif predict == 2:
        attack_icon = "🛡️"
        attack_type = "DDoS_UDP"
        attack_info = "UDP-based DDoS attacks send large numbers of UDP packets to random ports, causing the target to become unreachable."
        recommendation = "Block unnecessary UDP ports and use rate limiting to mitigate attack impact."
    elif predict == 3:
        attack_icon = "🔑"
        attack_type = "Password Attack"
        attack_info = "Password attacks attempt to gain unauthorized access by guessing or cracking user passwords."
        recommendation = "Enforce strong password policies and enable account lockout after repeated failed attempts."
    elif predict == 4:
        attack_icon = "🔍"
        attack_type = "Port Scanning"
        attack_info = "Port scanning identifies open ports and services available on a networked device."
        recommendation = "Use intrusion detection systems and block IPs that perform aggressive scanning."
    elif predict == 5:
        attack_icon = "💀"
        attack_type = "Ransomware"
        attack_info = "Ransomware encrypts files and demands payment for decryption keys."
        recommendation = "Maintain regular backups and avoid opening suspicious email attachments or links."
    elif predict == 6:
        attack_icon = "🛠️"
        attack_type = "Vulnerability Scanner"
        attack_info = "Vulnerability scanners probe systems for known weaknesses to exploit."
        recommendation = "Regularly update software and patch vulnerabilities promptly."

    return render_template(
        'result1.html',
        attack_icon=attack_icon,
        attack_type=attack_type,
        attack_info=attack_info,
        recommendation=recommendation
    )

@app.route('/predict1',methods=['POST'])
def predict1():
    int_features= [float(x) for x in request.form.values()]
    print(int_features,len(int_features))
    final4=[np.array(int_features)]
    model = joblib.load('models/toniot/model.sav')
    predict = int(model.predict(final4))
    print(f"predict: {predict}")

    attack_icon = None
    attack_type = None
    attack_info = None
    recommendation = None

    if predict == 0:
        attack_icon = "🚪"
        attack_type = "Backdoor"
        attack_info = "A backdoor is a method of bypassing normal authentication to gain unauthorized access to a system."
        recommendation = "Regularly scan for unusual accounts and processes, and keep systems patched."
    elif predict == 1:
        attack_icon = "🛡️"
        attack_type = "DDoS"
        attack_info = "Distributed Denial of Service attacks flood a target with traffic from multiple sources, causing service disruption."
        recommendation = "Use DDoS protection services and monitor for abnormal traffic spikes."
    elif predict == 2:
        attack_icon = "⚡"
        attack_type = "DoS"
        attack_info = "Denial of Service attacks overwhelm a system with requests, making it unavailable to legitimate users."
        recommendation = "Implement rate limiting and monitor for unusual request patterns."
    elif predict == 3:
        attack_icon = "💉"
        attack_type = "Injection"
        attack_info = "Injection attacks insert malicious code into a program, often via input fields, to manipulate or access data."
        recommendation = "Validate and sanitize all user inputs to prevent code injection."
    elif predict == 4:
        attack_icon = "🕵️"
        attack_type = "MITM (Man-in-the-Middle)"
        attack_info = "MITM attacks intercept and possibly alter communication between two parties without their knowledge."
        recommendation = "Use encryption (HTTPS, VPNs) and avoid unsecured networks."
    elif predict == 5:
        attack_icon = "✅"
        attack_type = "Normal"
        attack_info = "No attack detected. The network activity appears normal."
        recommendation = "Continue monitoring for suspicious activity."
    elif predict == 6:
        attack_icon = "🔑"
        attack_type = "Password Attack"
        attack_info = "Password attacks attempt to gain unauthorized access by guessing or cracking user passwords."
        recommendation = "Enforce strong password policies and enable account lockout after repeated failed attempts."
    elif predict == 7:
        attack_icon = "💀"
        attack_type = "Ransomware"
        attack_info = "Ransomware encrypts files and demands payment for decryption keys."
        recommendation = "Maintain regular backups and avoid opening suspicious email attachments or links."
    elif predict == 8:
        attack_icon = "🔍"
        attack_type = "Scanning"
        attack_info = "Scanning attacks probe systems for open ports and vulnerabilities."
        recommendation = "Use firewalls and intrusion detection systems to block and monitor scans."
    elif predict == 9:
        attack_icon = "❌"
        attack_type = "XSS (Cross-Site Scripting)"
        attack_info = "XSS attacks inject malicious scripts into web pages viewed by other users."
        recommendation = "Sanitize user input and use Content Security Policy (CSP) headers."

    return render_template(
        'result2.html',
        attack_icon=attack_icon,
        attack_type=attack_type,
        attack_info=attack_info,
        recommendation=recommendation
    )

@app.route('/predict2',methods=['POST'])
def predict2():
    int_features= [float(x) for x in request.form.values()]
    print(int_features,len(int_features))
    final4=[np.array(int_features)]
    model = joblib.load('models/wustliiot/model.sav')
    predict = int(model.predict(final4))
    print(f"predict: {predict}")

    attack_icon = None
    attack_type = None
    attack_info = None
    recommendation = None

    if predict == 0:
        attack_icon = "🚪"
        attack_type = "Backdoor"
        attack_info = "A backdoor is a method of bypassing normal authentication to gain unauthorized access to a system."
        recommendation = "Regularly scan for unusual accounts and processes, and keep systems patched."
    elif predict == 1:
        attack_icon = "🔌"
        attack_type = "CommInj (Command Injection)"
        attack_info = "Command Injection attacks execute arbitrary commands on the host operating system via a vulnerable application."
        recommendation = "Sanitize and validate all user inputs to prevent command injection."
    elif predict == 2:
        attack_icon = "⚡"
        attack_type = "DoS"
        attack_info = "Denial of Service attacks overwhelm a system with requests, making it unavailable to legitimate users."
        recommendation = "Implement rate limiting and monitor for unusual request patterns."
    elif predict == 3:
        attack_icon = "🔍"
        attack_type = "Reconn (Reconnaissance)"
        attack_info = "Reconnaissance attacks gather information about a target system to find vulnerabilities."
        recommendation = "Monitor network traffic for scanning and probing activities."
    elif predict == 4:
        attack_icon = "✅"
        attack_type = "Normal"
        attack_info = "No attack detected. The network activity appears normal."
        recommendation = "Continue monitoring for suspicious activity."

    return render_template(
        'result3.html',
        attack_icon=attack_icon,
        attack_type=attack_type,
        attack_info=attack_info,
        recommendation=recommendation
    )

@app.errorhandler(404)
def page_not_found(e):
    return render_template('notfound.html'), 404


if __name__ == "__main__":
    app.run(debug=True)
