import pickle

model = pickle.load(open("phishing_model.pkl","rb"))
vectorizer = pickle.load(open("vectorizer.pkl","rb"))

url = input("Enter URL to scan: ")

url_vector = vectorizer.transform([url])

prediction = model.predict(url_vector)

if prediction[0] == "phishing":
    print("⚠ WARNING: Phishing Website Detected")
else:
    print("✅ Safe Website")
