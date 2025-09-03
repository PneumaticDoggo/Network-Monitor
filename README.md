# Network Monitor

A comprehensive network monitoring and loop detection system with machine learning-powered topology visualization and SNMP integration.

## Overview

Network Monitor is an enterprise-grade network analysis tool designed to detect potential network loops, visualize network topology in real-time, and provide intelligent monitoring of network infrastructure. The system uses machine learning algorithms to identify anomalies and potential loop conditions before they cause network outages.

## Key Features

### Network Loop Detection
- **Machine Learning-Based Detection**: Uses isolation forest algorithms to identify potential loop conditions
- **Real-time Monitoring**: Continuous packet analysis for loop indicators
- **SNMP Integration**: Correlates loop detection with specific switch ports
- **Risk Assessment**: Calculates and displays loop risk scores for devices

### Topology Visualization
- **Layer 2 & Layer 3 Views**: Separate visualizations for MAC-level and IP-level topologies
- **Intelligent Filtering**: Smart device filtering to reduce visual clutter
- **Dynamic Layout**: Self-organizing network graphs with infrastructure-centric positioning
- **Real-time Updates**: Live topology updates as devices are discovered

### SNMP Monitoring
- **Multi-version Support**: SNMP v1, v2c, and v3 with authentication
- **Switch Port Monitoring**: Track port status, utilization, and STP states
- **MAC Table Analysis**: Monitor MAC address tables for loop indicators
- **Vendor Detection**: Automatic device vendor identification

### Advanced Analytics
- **Adaptive Thresholds**: Dynamic threshold adjustment based on network patterns
- **Anomaly Detection**: ML-powered identification of unusual network behavior
- **Traffic Analysis**: Comprehensive packet capture and analysis
- **Historical Trending**: Track network behavior patterns over time

## Installation

### Prerequisites

- Python 3.7 or higher
- Administrative privileges (for packet capture)
- Windows: Npcap or WinPcap driver (for packet capture)
- Linux: libpcap development libraries

### Quick Install

```bash
# Clone the repository
git clone https://github.com/yourusername/Network-Monitor.git
cd Network-Monitor

# Install dependencies
pip install -r requirements.txt

# Run the application
python NWMonitor.py
```

### Detailed Installation

1. **Install Python Dependencies**
   ```bash
   pip install -r requirements.txt
   ```

2. **Platform-Specific Setup**

   **Windows:**
   - Install Npcap from https://npcap.com/
   - Run Command Prompt as Administrator
   - Execute: `python NWMonitor.py`

   **Linux:**
   ```bash
   # Install system dependencies
   sudo apt-get update
   sudo apt-get install python3-pip python3-tk iproute2 bridge-utils net-tools
   
   # Install Python packages
   pip3 install -r requirements.txt
   
   # Run with sudo for packet capture
   sudo python3 NWMonitor.py
   ```

   **macOS:**
   ```bash
   # Install Homebrew if not present
   /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
   
   # Install dependencies
   brew install python-tk
   pip3 install -r requirements.txt
   
   # Run with sudo for packet capture
   sudo python3 NWMonitor.py
   ```

## Usage

### Basic Operation

1. **Start the Application**
   ```bash
   python NWMonitor.py
   ```

2. **Select Network Interface**
   - Choose your network interface from the dropdown
   - Click "Start Monitoring"

3. **Configure SNMP (Optional)**
   - Click "Configure SNMP"
   - Add your network switches with appropriate credentials
   - Enable SNMP monitoring checkbox

4. **View Topology**
   - Switch between Layer 2 and Layer 3 tabs
   - Use topology filter dropdown for different views:
     - **Intelligent**: Shows infrastructure + active devices
     - **Infrastructure Only**: Shows only switches and routers
     - **All Devices**: Shows all detected devices

### Advanced Features

#### Loop Detection
- Monitor the "Loop Detection" panel for risk assessment
- Click "Detailed Analysis" for comprehensive loop information
- Use "Force Scan" to trigger immediate loop detection

#### Network Discovery
- Click "Network Scan" to discover devices on the network
- Results include IP addresses, MAC addresses, and vendors
- Automatic periodic scanning when monitoring is active

#### Filtering Options
- **Topology View**: Control which devices are displayed
- **SNMP Monitoring**: Enable for switch port correlation
- **Adaptive Thresholds**: Automatic threshold adjustment

## Configuration

### SNMP Configuration

The system supports multiple SNMP versions:

**SNMP v1/v2c:**
- Community string (default: "public")

**SNMP v3:**
- Username
- Authentication: MD5 or SHA
- Privacy: DES or AES
- Passwords for auth and privacy

### Network Interface Selection

The application automatically detects available network interfaces. Select the interface connected to the network you want to monitor.

### Performance Tuning

For large networks, consider:
- Using "Infrastructure Only" topology view
- Increasing packet capture batch size
- Adjusting adaptive threshold sensitivity

## Troubleshooting

### Common Issues

**"Permission Denied" Errors:**
- Windows: Run as Administrator
- Linux/macOS: Use sudo
- Ensure packet capture drivers are installed

**No Devices Detected:**
- Verify network interface selection
- Check network connectivity
- Ensure monitoring is started
- Try manual network scan

**SNMP Connection Issues:**
- Verify SNMP is enabled on target devices
- Check community strings/credentials
- Confirm network connectivity to SNMP devices
- Verify SNMP version compatibility

**Performance Issues:**
- Use topology filtering to reduce load
- Limit SNMP device count
- Close unnecessary applications
- Consider running on dedicated monitoring system

### Package Installation Issues

**netifaces Build Errors (Windows):**
```bash
# Try pre-built wheel
pip install --only-binary=all netifaces

# Or install build tools
# Download from: https://visualstudio.microsoft.com/visual-cpp-build-tools/

# Or skip netifaces (program works without it)
```

**Missing GUI Libraries (Linux):**
```bash
sudo apt-get install python3-tk
```

## System Requirements

### Minimum Requirements
- Python 3.7+
- 2GB RAM
- 1GB available disk space
- Administrative privileges

### Recommended Requirements
- Python 3.9+
- 4GB RAM
- 2GB available disk space
- Dedicated network monitoring system
- Multiple network interfaces for comprehensive monitoring

### Supported Platforms
- Windows 10/11
- Linux (Ubuntu 18.04+, CentOS 7+, RHEL 7+)
- macOS 10.15+

## Contributing

We welcome contributions to improve Network Monitor:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/improvement`)
3. Commit your changes (`git commit -am 'Add new feature'`)
4. Push to the branch (`git push origin feature/improvement`)
5. Create a Pull Request

### Development Guidelines
- Follow PEP 8 style guidelines
- Add unit tests for new features
- Update documentation for API changes
- Test on multiple platforms when possible

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Security Considerations

- This tool requires administrative privileges for packet capture
- SNMP credentials are stored in memory only
- Network traffic is analyzed but not stored permanently
- Ensure secure storage of SNMP v3 credentials
- Run in isolated network environments when possible

## Support

For issues, questions, or contributions:
- GitHub Issues: Report bugs and request features
- Documentation: Check this README and inline code comments
- Community: Join discussions in GitHub Discussions

## Acknowledgments

- Built with Python and tkinter for cross-platform compatibility
- Uses Scapy for packet capture and analysis
- NetworkX for graph algorithms and visualization
- scikit-learn for machine learning capabilities
- SNMP libraries for network device integration
