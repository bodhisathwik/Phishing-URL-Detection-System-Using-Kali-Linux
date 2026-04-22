from flask import Flask, request, render_template_string
import pickle
from scanner import analyze_url

app = Flask(__name__)

model = pickle.load(open("phishing_model.pkl","rb"))
vectorizer = pickle.load(open("vectorizer.pkl","rb"))

HTML = """

<h1>🛡 PhishGuard AI</h1>

<form method="post">

<input name="url" style="width:400px;height:30px" placeholder="Enter website URL">

<button type="submit">Scan Website</button>

</form>

{% if result %}

<h2>{{result}}</h2>

<h3>Risk Score: {{risk}}</h3>

<ul>
{% for r in reasons %}
<li>{{r}}</li>
{% endfor %}
</ul>

{% endif %}

"""

@app.route("/",methods=["GET","POST"])
def home():

    result=None
    risk=0
    reasons=[]

    if request.method=="POST":

        url=request.form["url"]

        vec=vectorizer.transform([url])
        prediction=model.predict(vec)[0]

        risk,reasons=analyze_url(url)

        if prediction=="phishing":
            result="⚠ AI Model: Phishing Website Detected"
        else:
            result="✅ AI Model: Website Looks Safe"

    return render_template_string(HTML,result=result,risk=risk,reasons=reasons)

app.run(host="0.0.0.0",port=5000)
