# RealTime Network Dashboard

A Python/Streamlit prototype for visualizing IPv4 packet metadata captured locally with Scapy.

## Features

- Capture in a background thread and display up to the most recent 10,000 IPv4 packet records.
- Show protocol distribution, packets per second and top source IP addresses with Plotly.
- Display recent records and selected packet metadata, with optional geographic mapping from Nominatim lookups.
- Refresh the dashboard periodically.

The selected-packet view displays metadata rather than raw packet payload. The hostname-resolution control currently references an undefined helper. This is a prototype, not a production network monitoring service.

## Run locally

Install Python, a compatible packet-capture backend for your operating system, and the necessary capture permissions.

```sh
git clone https://github.com/codeWithLFN/RealTimeNetwork-Dashboard.git
cd RealTimeNetwork-Dashboard
python -m venv .venv
# Activate the virtual environment for your shell
python -m pip install -r requirements.txt
python -m streamlit run dashboard.py
```

If capture fails with a permission error, configure only the necessary capture privileges for the local environment rather than exposing an elevated dashboard publicly. Capture traffic only on interfaces you are authorized to monitor. The capture processor automatically attempts geographical lookups of source IP addresses using an external service; use synthetic traffic in demonstrations and do not collect private network data unnecessarily.

## Technologies

Python, Streamlit, pandas, Plotly, Scapy and geopy.
