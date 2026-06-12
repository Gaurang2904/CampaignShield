# CampaignShield

An advanced **Attack Attribution Pipeline** for detecting and attributing malware campaigns through network traffic analysis. CampaignShield uses behavioral analysis, infrastructure overlap detection, timing correlation, and threat intelligence to identify coordinated attack campaigns.

## Features

🎯 **Multi-Phase Analysis Pipeline**
- **Phase 1**: Data Ingestion from CTU-13 datasets or raw network flows
- **Phase 2**: Feature Engineering (entropy, beacon scores, traffic patterns)
- **Phase 3**: Clustering to group related network flows
- **Phase 4**: Infrastructure Analysis (IP geolocation, ISP mapping)
- **Phase 5**: Timing Correlation (detect synchronized behaviors)
- **Phase 6**: Attribution Scoring using weighted behavioral indicators
- **Phase 7**: Threat Intelligence Integration (VirusTotal, AbuseIPDB)
- **Phase 8**: Drift Detection for behavioral anomalies
- **Phase 9**: Report Generation with PDF exports

📊 **Interactive Dashboard**
- Real-time campaign visualization with Dash
- Network graph analysis with Cytoscape
- Time-series behavioral trends
- Attribution confidence scores
- Threat intelligence enrichment
- IoT and enterprise traffic detection

🔬 **Machine Learning**
- XGBoost-based behavioral classification
- Unsupervised clustering for campaign grouping
- Behavioral cohesion scoring
- Automated feature extraction from NetFlow data

🌐 **Enterprise Ready**
- MySQL database backend
- RESTful API for programmatic access
- Docker & Kubernetes deployment support
- Demo mode for testing (no API keys required)
- Support for production CTU-13 datasets

## Quick Start

### Prerequisites
- Python 3.9+
- MySQL 5.7+ (or MariaDB)
- Docker (optional)

### Installation

```bash
# Clone the repository
git clone https://github.com/Gaurang2904/CampaignShield.git
cd CampaignShield

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Setup environment variables
cp .env.example .env
# Edit .env with your credentials (optional for demo mode)
```

### Configuration

Edit `config.yaml` to customize:
- Attribution weights for behavioral, infrastructure, timing, and threat intel signals
- Clustering parameters (k_min, k_max)
- Drift detection thresholds
- Threat intelligence thresholds
- Dashboard host/port

### Running the Pipeline

**Demo Mode** (Synthetic Data - No Credentials Required)
```bash
python src/pipeline.py --demo
```

**With Real CTU-13 Data**
```bash
python src/pipeline.py --zip /path/to/CTU-13.zip
python src/pipeline.py --zip /path/to/CTU-13.zip --max-scenarios 2
```

**Individual Phases**
```bash
python src/01_ingest.py
python src/02_features.py
python src/03_clustering.py
python src/04_infrastructure.py
python src/05_timing.py
python src/06_attribution.py
python src/07_threat_intel.py
python src/08_drift.py
python src/09_report.py
```

### Launch Dashboard

```bash
python server.py
```

Navigate to `http://localhost:5000` to access the interactive dashboard.

## Project Structure

```
CampaignShield/
├── src/                      # Core pipeline modules
│   ├── 01_ingest.py         # Data ingestion from CTU-13/NetFlow
│   ├── 02_features.py       # Feature engineering
│   ├── 03_clustering.py     # Campaign clustering
│   ├── 04_infrastructure.py # IP/ISP analysis
│   ├── 05_timing.py         # Temporal correlation
│   ├── 06_attribution.py    # Attribution scoring
│   ├── 07_threat_intel.py   # Threat intelligence
│   ├── 08_drift.py          # Anomaly detection
│   ├── 09_report.py         # Report generation
│   ├── pipeline.py          # Orchestrator
│   └── demo_generator.py    # Synthetic data for testing
├── dashboard/               # Dash frontend
│   ├── app.py              # Main dashboard app
│   ├── layouts/            # Dashboard page layouts
│   └── callbacks/          # Dash callbacks
├── api/                     # Flask REST API
│   └── routes.py           # API endpoints
├── database/                # Database management
│   ├── db.py               # SQLAlchemy models
│   └── schema.sql          # Database schema
├── data/                    # Data storage
│   ├── raw/                # Raw input data
│   ├── processed/          # Processed results
│   ├── reports/            # Generated reports
│   └── uploads/            # User uploads
├── docker/                  # Container configuration
│   ├── Dockerfile
│   ├── docker-compose.yml
│   └── k8s/                # Kubernetes manifests
├── tests/                   # Unit tests
├── notebooks/              # Jupyter notebooks (EDA)
├── config.yaml             # Configuration
├── requirements.txt        # Python dependencies
└── server.py              # Dashboard server entry point
```

## Attribution Model

CampaignShield uses a weighted attribution formula:

```
C(k) = w1·B(k) + w2·I(k) + w3·T(k) + w4·M(k)
```

Where:
- **B(k)** = Behavioral Cohesion (flow patterns, entropy, beacon detection)
- **I(k)** = Infrastructure Overlap (shared IPs, ISPs, geolocation)
- **T(k)** = Timing Correlation (synchronized activities)
- **M(k)** = Threat Intel Match (VirusTotal, AbuseIPDB scores)
- **w1, w2, w3, w4** = Configurable weights (default: 0.35, 0.25, 0.20, 0.20)

## API Usage

```python
import requests

# Get campaign summary
response = requests.get('http://localhost:5000/api/campaigns')
campaigns = response.json()

# Get attribution details for a campaign
response = requests.get(f'http://localhost:5000/api/campaigns/{campaign_id}')
details = response.json()

# Get threat intelligence for an IP
response = requests.get('http://localhost:5000/api/threat-intel/192.168.1.1')
threat_data = response.json()
```

## Docker Deployment

**Standalone Container**
```bash
docker build -f docker/Dockerfile -t campaignshield:latest .
docker run -p 5000:5000 -e FLASK_ENV=production campaignshield:latest
```

**Docker Compose** (with MySQL)
```bash
docker-compose -f docker/docker-compose.yml up -d
```

**Kubernetes**
```bash
kubectl apply -f docker/k8s/deployment.yaml
```

## Testing

```bash
# Run all tests
pytest

# Run specific test module
pytest tests/test_attribution.py

# With coverage
pytest --cov=src tests/
```

## Configuration Examples

### High Precision Attribution
```yaml
attribution_weights:
  w1: 0.50  # Behavioral (highest)
  w2: 0.30
  w3: 0.10
  w4: 0.10
```

### Balanced Detection
```yaml
attribution_weights:
  w1: 0.35
  w2: 0.25
  w3: 0.20
  w4: 0.20
```

### Threat Intel Focused
```yaml
attribution_weights:
  w1: 0.20
  w2: 0.25
  w3: 0.25
  w4: 0.30  # Threat intel (highest)
```

## Data Sources

- **CTU-13**: Czech Technical University malware traffic captures
  - [CTU-13 Datasets](https://www.stratosphereips.org/datasets-ctu13)
  - Binetflow CSV format
- **VirusTotal**: IP/domain threat intelligence
- **AbuseIPDB**: IP reputation scoring

## Dependencies

- **ML**: scikit-learn, XGBoost, TensorFlow
- **Web**: Flask, Dash, Plotly
- **Data**: pandas, NumPy, SciPy
- **Network**: NetworkX, ipwhois
- **Database**: SQLAlchemy, PyMySQL
- **Reporting**: ReportLab, Matplotlib, Seaborn

See `requirements.txt` for full list and versions.

## Performance Metrics

- **Processing Speed**: ~50,000 flows per minute (single machine)
- **Clustering**: O(n log n) with hierarchical agglomerative clustering
- **Attribution**: Real-time (< 100ms per query)
- **Dashboard Response**: < 500ms for typical queries

## Troubleshooting

**MySQL Connection Error**
```bash
# Check database service is running
mysql -u root -p -e "SELECT 1;"

# Update .env with correct credentials
# or use demo mode: python src/pipeline.py --demo
```

**Missing Dependencies**
```bash
pip install --upgrade -r requirements.txt
```

**Dashboard Won't Start**
```bash
# Check port 5000 is available
netstat -an | grep 5000
# Or use custom port: FLASK_PORT=8000 python server.py
```

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

This project is licensed under the MIT License - see LICENSE file for details.

## Author

**Gaurang** - [GitHub Profile](https://github.com/Gaurang2904)

## Citation

If you use CampaignShield in research, please cite:

```bibtex
@software{CampaignShield2024,
  author = {Gaurang},
  title = {CampaignShield: Attack Attribution Pipeline},
  url = {https://github.com/Gaurang2904/CampaignShield},
  year = {2024}
}
```

## Support

For issues, questions, or suggestions:
- 📧 Open an issue on [GitHub Issues](https://github.com/Gaurang2904/CampaignShield/issues)
- 💬 Check existing documentation in `/notebooks`
- 📖 Review configuration examples in `config.yaml`

---

**Made with ❤️ for cybersecurity research and enterprise threat detection**
