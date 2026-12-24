from flask import Flask, jsonify, render_template_string, request
import numpy as np
from sklearn.ensemble import RandomForestClassifier

app = Flask(__name__)

# Generate a demonstration dataset.
np.random.seed(42)
X = np.random.rand(3000, 5)
X[:, 0] *= 2000       # Packets per second
X[:, 1] *= 1000000    # Bytes per second
X[:, 2] *= 100        # Failed connections
X[:, 3] *= 100        # Unique destination ports
X[:, 4] *= 300        # Connection duration in seconds

y = (
	(X[:, 0] > 1200)
	| (X[:, 1] > 750000)
	| (X[:, 2] > 45)
	| (X[:, 3] > 55)
).astype(int)

# Train the demonstration model.
model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X, y)

HTML = """\
<!DOCTYPE html>
<html>
<head>
<title>NIDS - Network Intrusion Detection</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body { margin: 0; font-family: Arial, sans-serif; background: #101827; color: white; text-align: center; }
header { background: #17243a; padding: 22px; }
h1 { color: #38bdf8; }
.container { max-width: 500px; margin: 25px auto; padding: 20px; background: #1e293b; border-radius: 14px; }
input { box-sizing: border-box; width: 100%; padding: 12px; margin: 8px 0 16px; border: 0; border-radius: 6px; }
label { display: block; text-align: left; }
button { width: 100%; padding: 14px; background: #0284c7; border: 0; color: white; font-size: 17px; border-radius: 7px; cursor: pointer; }
#result { margin-top: 20px; padding: 15px; border-radius: 8px; background: #334155; }
footer { color: #94a3b8; padding: 20px; }
</style>
</head>
<body>
<header>
<h1>NETWORK INTRUSION DETECTION</h1>
<p>Machine Learning Based Security System</p>
</header>
<main class="container">
<h2>Network Traffic Analysis</h2>
<label for="packets">Packets per second</label>
<input id="packets" type="number" min="0" max="1000000" value="100">
<label for="bytes">Bytes per second</label>
<input id="bytes" type="number" min="0" max="1000000000" value="50000">
<label for="failed">Failed connections</label>
<input id="failed" type="number" min="0" max="1000000" value="2">
<label for="ports">Unique destination ports</label>
<input id="ports" type="number" min="0" max="65535" value="5">
<label for="duration">Connection duration (seconds)</label>
<input id="duration" type="number" min="0" max="1000000" value="30">
<button type="button" onclick="detect()">ANALYZE NETWORK TRAFFIC</button>
<div id="result" aria-live="polite">Enter traffic values and click Analyze.</div>
</main>
<footer>NIDS Project | Python + Flask + Machine Learning</footer>
<script>
async function detect() {
	const values = {
		packets: Number(document.getElementById("packets").value),
		bytes: Number(document.getElementById("bytes").value),
		failed: Number(document.getElementById("failed").value),
		ports: Number(document.getElementById("ports").value),
		duration: Number(document.getElementById("duration").value)
	};
	const result = document.getElementById("result");
	if (Object.values(values).some(v => !Number.isFinite(v) || v < 0)) {
		result.textContent = "Please enter valid non-negative numbers.";
		return;
	}

	result.textContent = "Analyzing traffic...";
	try {
		const response = await fetch("/predict", {
			method: "POST",
			headers: {"Content-Type": "application/json"},
			body: JSON.stringify(values)
		});
		const data = await response.json();
		if (!response.ok) {
			throw new Error(data.error || "Analysis failed");
		}
		result.innerHTML = "<h2></h2><p></p><p></p>";
		result.querySelector("h2").textContent = data.prediction;
		result.querySelectorAll("p")[0].textContent = "Risk score: " + data.risk_score + "%";
		result.querySelectorAll("p")[1].textContent = data.message;
	} catch (error) {
		result.textContent = "Error: " + error.message;
	}
}
</script>
</body>
</html>
"""


@app.route("/")
def home():
	return render_template_string(HTML)


@app.route("/predict", methods=["POST"])
def predict():
	try:
		data = request.get_json()
		if not isinstance(data, dict):
			return jsonify({"error": "Invalid input"}), 400

		keys = ["packets", "bytes", "failed", "ports", "duration"]
		values = [float(data[key]) for key in keys]
		if not np.all(np.isfinite(values)) or min(values) < 0:
			return jsonify({"error": "Values must be finite and non-negative"}), 400

		features = np.array([values])
		prediction = int(model.predict(features)[0])
		probabilities = model.predict_proba(features)[0]
		risk = round(float(probabilities[1]) * 100, 2)

		if prediction == 1:
			result = "SUSPICIOUS TRAFFIC"
			message = "Potential network intrusion detected."
		else:
			result = "NORMAL TRAFFIC"
			message = "No suspicious pattern detected by the demo model."

		return jsonify({"prediction": result, "risk_score": risk, "message": message})
	except (KeyError, TypeError, ValueError):
		return jsonify({"error": "Please provide all five valid traffic values"}), 400


@app.route("/health")
def health():
	return jsonify({"status": "running"})


if __name__ == "__main__":
	app.run(host="0.0.0.0", port=5000)
