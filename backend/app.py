from flask import Flask, request, jsonify
from utils import final_decision
from flask_cors import CORS

app = Flask(__name__)
CORS(app)   # ✅ ADD THIS

@app.route('/')
def home():
    return "Malicious URL Detector Running!"

@app.route('/check', methods=['POST'])
def check():
    data = request.json
    url = data.get("url")

    result = final_decision(url)

    return jsonify({"result": result})

if __name__ == "__main__":
    app.run(debug=True)