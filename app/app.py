from flask import Flask
import os, psycopg2
app = Flask(__name__)
@app.route("/")
def home():
    try:
        c = psycopg2.connect(host="db", user="app", password=os.environ["DB_PASS"], dbname="app"); c.close()
        return "web ok, db ok"
    except Exception as e:
        return f"web ok, db error: {e}", 500
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)