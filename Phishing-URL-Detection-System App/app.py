from flask import Flask, request, render_template_string
import pickle
import Levenshtein
import whois
import datetime
import ssl
import socket
import requests

app = Flask(__name__)

# Load ML model
model = pickle.load(open("phishing_model.pkl","rb"))
vectorizer = pickle.load(open("vectorizer.pkl","rb"))

# trusted domains
trusted_sites = [
"google.com","amazon.com","facebook.com",
"paypal.com","github.com","microsoft.com",
"apple.com","linkedin.com"
]

# popular domains for similarity detection
popular_sites = [
"google.com","amazon.com","facebook.com",
"paypal.com","microsoft.com","apple.com"
]

scan_count = 0
phishing_count = 0


# DOMAIN SIMILARITY
def check_similarity(url):

    for site in popular_sites:
        score = Levenshtein.ratio(url, site)

        if score > 0.7 and url != site:
            return True, site

    return False, None


# BASIC URL RISK ANALYSIS
def calculate_risk(url):

    risk = 0
    reasons = []

    suspicious_words = [
    "login","secure","verify","update",
    "account","bank","signin","confirm"
    ]

    for word in suspicious_words:
        if word in url.lower():
            risk += 1
            reasons.append("Suspicious keyword detected: "+word)

    if len(url) > 50:
        risk += 1
        reasons.append("URL is unusually long")

    if url.count(".") > 3:
        risk += 1
        reasons.append("Too many subdomains")

    if not url.startswith("https"):
        risk += 1
        reasons.append("Website not using HTTPS")

    return risk, reasons


# DOMAIN AGE CHECK
def check_domain_age(domain):

    try:
        w = whois.whois(domain)

        creation = w.creation_date

        if isinstance(creation, list):
            creation = creation[0]

        age = (datetime.datetime.now() - creation).days

        if age < 30:
            return True, age
        else:
            return False, age

    except:
        return False, None


# SSL CHECK
def check_ssl(domain):

    try:
        context = ssl.create_default_context()

        with socket.create_connection((domain,443)) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()

        return True

    except:
        return False


# THREAT INTELLIGENCE (PhishTank)
def check_phishtank(url):

    try:
        response = requests.get(
            "https://checkurl.phishtank.com/checkurl/",
            params={"url":url}
        )

        if "phishing" in response.text.lower():
            return True

    except:
        pass

    return False


HTML = """

<style>

body{
font-family:Arial;
background:#0f172a;
color:white;
text-align:center;
padding-top:60px;
}

.container{
width:800px;
margin:auto;
}

input{
width:420px;
height:38px;
padding:8px;
border-radius:6px;
border:none;
}

button{
height:40px;
background:#22c55e;
color:white;
border:none;
padding:10px 20px;
border-radius:6px;
}

.result{
margin-top:40px;
font-size:24px;
}

.safe{color:#22c55e;}
.danger{color:#ef4444;}

.reason{
text-align:left;
margin-top:20px;
background:#111827;
padding:20px;
border-radius:8px;
}

.meter{
width:300px;
height:25px;
background:#222;
margin:auto;
border-radius:5px;
}

.bar{
height:25px;
background:red;
border-radius:5px;
}

.stats{
margin-top:40px;
background:#111827;
padding:20px;
border-radius:8px;
}

</style>

<div class="container">

<h1>🛡 PhishGuard AI</h1>

<p>Advanced AI Phishing Detection System</p>

<form method="post">

<input name="url" placeholder="Enter suspicious URL">

<button type="submit">Scan Website</button>

</form>

{% if result %}

<div class="result">

<h2 class="{{class_name}}">{{result}}</h2>

<h3>Risk Score: {{risk}}</h3>

<h3>Threat Level</h3>

<div class="meter">
<div class="bar" style="width:{{risk*20}}%"></div>
</div>

</div>

<div class="reason">

<h3>Security Analysis</h3>

<ul>

{% for r in reasons %}
<li>{{r}}</li>
{% endfor %}

</ul>

</div>

{% endif %}

<div class="stats">

<h3>System Statistics</h3>

<p>Total Scans: {{scans}}</p>

<p>Phishing Detected: {{phishing}}</p>

</div>

</div>

"""


@app.route("/",methods=["GET","POST"])
def home():

    global scan_count
    global phishing_count

    result=None
    risk=0
    reasons=[]
    class_name=""

    if request.method=="POST":

        url=request.form["url"]

        scan_count += 1

        domain = url.replace("https://","").replace("http://","").split("/")[0]

        if any(site in url for site in trusted_sites):
            prediction = "safe"
        else:
            vec = vectorizer.transform([url])
            prediction = model.predict(vec)[0]

        risk,reasons = calculate_risk(url)

        similar,site = check_similarity(url)

        if similar:
            risk += 2
            reasons.append("URL similar to "+site)

        new_domain,age = check_domain_age(domain)

        if new_domain:
            risk += 2
            reasons.append("Domain very new ("+str(age)+" days old)")

        if not check_ssl(domain):
            risk += 1
            reasons.append("Invalid SSL certificate")

        if check_phishtank(url):
            risk += 3
            reasons.append("Listed in phishing database")

        if prediction=="phishing":
            result="⚠ Phishing Website Detected"
            class_name="danger"
            phishing_count += 1
        else:
            result="✅ Website Appears Safe"
            class_name="safe"

    return render_template_string(
        HTML,
        result=result,
        risk=risk,
        reasons=reasons,
        class_name=class_name,
        scans=scan_count,
        phishing=phishing_count
    )


app.run(host="0.0.0.0",port=5000)
