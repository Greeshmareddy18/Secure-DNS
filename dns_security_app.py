import streamlit as st
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import time
from datetime import datetime

from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
from sklearn.svm import SVC
from sklearn.linear_model import LogisticRegression

st.set_page_config(page_title="Enterprise DNS Security", layout="wide")

st.markdown("<h1 style='color:#00FFAA;'>🛡 Enterprise DNS Security Intelligence System</h1>", unsafe_allow_html=True)
st.write("Multi-Layer DNS Infrastructure Protection using Machine Learning + Threat Intelligence")

# -----------------------------
# DATASET
# -----------------------------
data = pd.DataFrame({
    "query_length": [30,45,60,25,50,70,20,55,80,40,35,65,75,28,48],
    "ttl": [120,5,200,110,3,250,130,2,300,4,140,6,220,115,8],
    "packet_size": [90,300,85,88,280,95,92,310,100,270,85,290,110,93,260],
    "response_time": [10,2,12,11,1,14,9,3,15,2,8,1,13,10,2],
    "label": [0,1,0,0,1,0,0,1,0,1,0,1,0,0,1]
})

X = data.drop("label", axis=1)
y = data["label"]

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3)

# -----------------------------
# MODELS
# -----------------------------
rf = RandomForestClassifier()
svm = SVC(probability=True)
lr = LogisticRegression()
iso = IsolationForest(contamination=0.3)

rf.fit(X_train, y_train)
svm.fit(X_train, y_train)
lr.fit(X_train, y_train)
iso.fit(X)

rf_acc = accuracy_score(y_test, rf.predict(X_test))
svm_acc = accuracy_score(y_test, svm.predict(X_test))
lr_acc = accuracy_score(y_test, lr.predict(X_test))

# -----------------------------
# DASHBOARD METRICS
# -----------------------------
col1, col2, col3 = st.columns(3)
col1.metric("Random Forest Accuracy", f"{round(rf_acc*100,2)}%")
col2.metric("System Status", "ACTIVE 🟢")
col3.metric("Protection Mode", "ENABLED 🔐")

# -----------------------------
# MODEL COMPARISON
# -----------------------------
st.subheader("📊 Model Comparison")

comparison = pd.DataFrame({
    "Model": ["Random Forest", "SVM", "Logistic Regression"],
    "Accuracy": [rf_acc, svm_acc, lr_acc]
})
st.dataframe(comparison)

# -----------------------------
# MONITORING SECTION
# -----------------------------
st.subheader("📡 Live DNS Monitoring (Simulated)")

blacklist = {}
BLOCK_THRESHOLD = 3
log_data = []

if st.button("Start Monitoring"):

    attack_count = 0
    normal_count = 0
    progress = st.progress(0)

    for i in range(25):

        source_ip = f"192.168.1.{np.random.randint(1,50)}"
        query_len = np.random.randint(20,80)
        ttl = np.random.choice([3,5,100,120,200])
        pkt_size = np.random.randint(80,350)
        response_time = np.random.randint(1,15)

        input_data = np.array([[query_len, ttl, pkt_size, response_time]])

        prediction = rf.predict(input_data)
        anomaly = iso.predict(input_data)

        status = "Attack" if prediction[0]==1 else "Normal"

        # Threat Score
        threat_score = 0
        if ttl < 10: threat_score += 30
        if pkt_size > 250: threat_score += 25
        if response_time < 3: threat_score += 20

        # Blacklist Logic
        if status == "Attack":
            attack_count += 1
            blacklist[source_ip] = blacklist.get(source_ip,0)+1
        else:
            normal_count += 1

        blocked_ips = [ip for ip,count in blacklist.items() if count>=BLOCK_THRESHOLD]

        time_now = datetime.now().strftime("%H:%M:%S")

        log_data.append([time_now,source_ip,query_len,ttl,pkt_size,response_time,status,threat_score])

        progress.progress((i+1)/25)
        time.sleep(0.2)

    df = pd.DataFrame(log_data,columns=[
        "Time","Source IP","Query Length","TTL",
        "Packet Size","Response Time","Status","Threat Score"
    ])

    st.write("### 🚨 Detection Log")
    st.dataframe(df)

    # Threat Level Indicator
    avg_threat = df["Threat Score"].mean()
    st.metric("Average Threat Score", round(avg_threat,2))

    if avg_threat < 20:
        st.success("Overall Threat Level: LOW 🟢")
    elif avg_threat < 50:
        st.warning("Overall Threat Level: MEDIUM 🟡")
    else:
        st.error("Overall Threat Level: HIGH 🔴")

    # Email Alert Simulation
    if avg_threat > 50:
        st.error("📧 SECURITY ALERT SENT TO ADMIN")

    # Blacklist Display
    st.subheader("🚫 Blocked IPs")
    st.write(blocked_ips if blocked_ips else "No IPs Blocked")

    # Traffic Summary Graph
    fig, ax = plt.subplots()
    ax.bar(["Normal","Attack"],[normal_count,attack_count])
    ax.set_title("Traffic Summary")
    st.pyplot(fig)

    # Attack Heatmap (Hourly)
    attack_times = pd.Series(np.random.randint(0,24,attack_count))
    heatmap_data = attack_times.value_counts().sort_index()

    fig2, ax2 = plt.subplots()
    ax2.bar(heatmap_data.index, heatmap_data.values)
    ax2.set_title("Attack Frequency by Hour")
    st.pyplot(fig2)

st.write("---")
st.write("🔐 DNSSEC Layer: Signature verification module active (Simulated)")