# Intrusion Detection System (IDS)

A comprehensive Python-based intrusion detection system that monitors network traffic, file system changes, and system processes to detect potential security threats in real-time.

## Features

### Network Monitoring
- **Packet Analysis**: Monitors network packets using Scapy library
- **Suspicious IP Detection**: Alerts on connections from known malicious IP addresses
- **Port Scanning Detection**: Identifies attempts to access suspicious ports (SSH, Telnet, RDP, SMB)
- **Connection Rate Limiting**: Detects excessive connection attempts from single sources
- **Protocol Analysis**: Monitors TCP/UDP traffic patterns

### File System Monitoring
- **Real-time File Watching**: Monitors file creation, modification, and deletion events
- **Content Analysis**: Scans files for suspicious patterns (passwords, admin credentials, etc.)
- **Size Monitoring**: Alerts on unusually large files (>100MB by default)
- **Directory Monitoring**: Watches multiple directories simultaneously
- **File Type Filtering**: Focuses on specific file extensions (.log, .txt, .conf, etc.)

### Process Monitoring
- **Suspicious Process Detection**: Identifies known malicious processes (nmap, netcat, telnet, etc.)
- **Command Line Analysis**: Monitors process command lines for dangerous commands
- **Resource Usage Monitoring**: Alerts on high CPU (>80%) and memory (>70%) usage
- **Process Lifecycle Tracking**: Monitors process creation and termination

### Alert System
- **Multi-level Alerts**: LOW, MEDIUM, HIGH, and CRITICAL alert levels
- **Color-coded Output**: Different colors for different alert severity levels
- **Comprehensive Logging**: Separate logs for system events and security alerts
- **Real-time Notifications**: Immediate console output and file logging
- **Detailed Context**: Each alert includes timestamp, description, and additional details

## Architecture

The IDS consists of several modular components:

```
IDS Core (ids_core.py)
├── AlertManager: Handles alert generation and logging
├── NetworkMonitor: Analyzes network traffic
├── FileMonitor: Monitors file system changes
├── ProcessMonitor: Tracks system processes
└── IntrusionDetectionSystem: Main coordinator
```

## Installation

### Prerequisites
- Python 3.7 or higher
- Administrator/root privileges (for network monitoring)
- Windows, Linux, or macOS

### Setup

1. **Clone or download the project files**

2. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Install system dependencies** (if needed):
   - **Windows**: No additional setup required
   - **Linux**: `sudo apt-get install python3-dev libpcap-dev`
   - **macOS**: `brew install libpcap`

## Configuration

The system uses `config.yaml` for configuration. Key settings include:

### Network Monitoring
```yaml
network:
  interface: "any"  # Monitor all interfaces
  packet_count: 100  # Packets per session
  timeout: 30        # Timeout in seconds
```

### Detection Rules
```yaml
detection_rules:
  network:
    suspicious_ports: [22, 23, 3389, 445]  # SSH, Telnet, RDP, SMB
    max_connections_per_minute: 50
    suspicious_ips: ["192.168.1.100"]  # Known malicious IPs
```

### File Monitoring
```yaml
file_monitoring:
  watch_directories: ["/var/log", "/etc", "./logs"]
  file_extensions: [".log", ".txt", ".conf"]
```

## Usage

### Quick Start

1. **Start the IDS**:
   ```bash
   python ids_cli.py start
   ```

2. **Check system status**:
   ```bash
   python ids_cli.py status
   ```

3. **View recent alerts**:
   ```bash
   python ids_cli.py logs alerts 20
   ```

### Command Line Interface

The IDS provides a comprehensive CLI with the following commands:

- `start [config]`: Start monitoring with optional custom config file
- `status`: Show system status and dependency checks
- `logs [type] [lines]`: View recent logs (main/alerts/all)
- `test`: Test the detection system with simulated events
- `help`: Show help information

### Examples

```bash
# Start with default configuration
python ids_cli.py start

# Start with custom configuration
python ids_cli.py start custom_config.yaml

# Check system status
python ids_cli.py status

# View last 50 alert log lines
python ids_cli.py logs alerts 50

# View all recent logs
python ids_cli.py logs all 100

# Test detection capabilities
python ids_cli.py test
```

## Testing

### Attack Simulation

Use the included attack simulator to test detection capabilities:

```bash
python test_attack.py
```

This script simulates various attack scenarios:
- File creation with suspicious content
- Large file creation
- High CPU/memory usage processes
- Network port scanning
- File deletion events

### Manual Testing

1. **Start the IDS** in one terminal:
   ```bash
   python ids_cli.py start
   ```

2. **Run test scenarios** in another terminal:
   ```bash
   # Create suspicious file
   echo "password: secret123" > test_file.txt
   
   # Create large file
   dd if=/dev/zero of=large_file.txt bs=1M count=101
   
   # Scan ports
   nmap localhost
   ```

3. **Check alerts** in the IDS terminal or logs

## Log Files

The IDS creates two main log files:

- `./logs/ids.log`: Main system logs with INFO level details
- `./logs/ids_alerts.log`: Security alerts and notifications

### Log Format

```
[LEVEL] YYYY-MM-DD HH:MM:SS: Message | Details: Additional information
```

Example:
```
[HIGH] 2024-01-15 14:30:25: Suspicious port access: 22 | Details: From 192.168.1.100:54321 to 192.168.1.50:22
```

## Alert Levels

- **LOW**: Minor issues, informational alerts
- **MEDIUM**: Moderate security concerns
- **HIGH**: Significant security threats
- **CRITICAL**: Immediate action required

## Customization

### Adding Detection Rules

1. **Network Rules**: Edit `config.yaml` to add suspicious IPs or ports
2. **File Rules**: Add patterns to `suspicious_patterns` list
3. **Process Rules**: Add process names to `suspicious_processes` list

### Custom Alert Actions

Modify `AlertManager.generate_alert()` to add custom actions:
- Email notifications
- SMS alerts
- Webhook calls
- Database logging

### Performance Tuning

Adjust configuration parameters for your environment:
- Increase `packet_count` for more thorough network analysis
- Modify `check_interval` for process monitoring frequency
- Adjust file size limits based on your file system

## Security Considerations

### Permissions
- **Network monitoring** requires administrator/root privileges
- **File monitoring** needs read access to watched directories
- **Process monitoring** requires system process access

### False Positives
- The system may generate false positives in high-traffic environments
- Adjust thresholds in `config.yaml` based on your baseline
- Review and whitelist legitimate high-activity processes

### Performance Impact
- Network monitoring can impact network performance
- File monitoring adds overhead to file system operations
- Process monitoring uses CPU cycles for system scanning

## Troubleshooting

### Common Issues

1. **Permission Denied**:
   - Run with administrator/root privileges
   - Check file and directory permissions

2. **Network Interface Not Found**:
   - Update `interface` setting in config.yaml
   - Use `ifconfig` (Linux/macOS) or `ipconfig` (Windows) to list interfaces

3. **Missing Dependencies**:
   - Run `pip install -r requirements.txt`
   - Install system dependencies for your OS

4. **High False Positive Rate**:
   - Adjust thresholds in configuration
   - Add legitimate processes to whitelist
   - Review and tune detection rules

### Debug Mode

Enable debug logging by changing the log level in `config.yaml`:
```yaml
logging:
  level: "DEBUG"
```

## Development

### Project Structure
```
IDS/
├── ids_core.py          # Core IDS functionality
├── ids_cli.py           # Command line interface
├── test_attack.py       # Attack simulation tests
├── config.yaml          # Configuration file
├── requirements.txt     # Python dependencies
├── README.md           # This file
└── logs/               # Log files (created at runtime)
    ├── ids.log
    └── ids_alerts.log
```

### Extending the IDS

The modular design makes it easy to add new detection capabilities:

1. **New Monitor Class**: Create a new monitoring class following the existing pattern
2. **Configuration**: Add new settings to `config.yaml`
3. **Integration**: Add the new monitor to `IntrusionDetectionSystem`

### Contributing

1. Follow the existing code style and patterns
2. Add comprehensive error handling
3. Include appropriate logging
4. Test thoroughly before submitting changes

## License

This project is provided as-is for educational and testing purposes. Use responsibly and in accordance with applicable laws and regulations.

## Disclaimer

This intrusion detection system is designed for educational and testing purposes. It should not be used as the sole security measure in production environments. Always implement multiple layers of security and consult with security professionals for production deployments. 