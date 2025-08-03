#!/usr/bin/env python3
"""
Intrusion Detection System Core Module
Provides network, file, and process monitoring capabilities
"""

import os
import sys
import time
import logging
import yaml
import psutil
from datetime import datetime, timedelta
from collections import defaultdict, deque
from scapy.all import sniff, IP, TCP, UDP
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from colorama import init, Fore, Style

# Initialize colorama for cross-platform colored output
init()

class AlertManager:
    """Manages alerts and notifications"""
    
    def __init__(self, config):
        self.config = config
        self.alert_levels = config['alerts']['alert_levels']
        self.setup_logging()
    
    def setup_logging(self):
        """Setup logging configuration"""
        log_config = self.config['logging']
        logging.basicConfig(
            level=getattr(logging, log_config['level']),
            format=log_config['format'],
            handlers=[
                logging.FileHandler(log_config['file']),
                logging.StreamHandler() if self.config['alerts']['console_output'] else logging.NullHandler()
            ]
        )
        self.logger = logging.getLogger(__name__)
    
    def generate_alert(self, level, message, details=None):
        """Generate an alert with specified level and message"""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        alert_msg = f"[{level}] {timestamp}: {message}"
        
        if details:
            alert_msg += f" | Details: {details}"
        
        # Color coding for different alert levels
        color_map = {
            'LOW': Fore.YELLOW,
            'MEDIUM': Fore.MAGENTA,
            'HIGH': Fore.RED,
            'CRITICAL': Fore.RED + Style.BRIGHT
        }
        
        color = color_map.get(level, Fore.WHITE)
        print(f"{color}{alert_msg}{Style.RESET_ALL}")
        
        # Log to file
        self.logger.warning(alert_msg)
        
        # Write to alert log file
        with open(self.config['alerts']['log_file'], 'a') as f:
            f.write(f"{alert_msg}\n")

class NetworkMonitor:
    """Monitors network traffic for suspicious activity"""
    
    def __init__(self, config, alert_manager):
        self.config = config
        self.alert_manager = alert_manager
        self.connection_counts = defaultdict(int)
        self.packet_history = deque(maxlen=1000)
        self.suspicious_ips = set(config['detection_rules']['network']['suspicious_ips'])
        self.suspicious_ports = set(config['detection_rules']['network']['suspicious_ports'])
        self.max_connections = config['detection_rules']['network']['max_connections_per_minute']
    
    def packet_callback(self, packet):
        """Callback function for packet processing"""
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            
            # Check for suspicious IPs
            if src_ip in self.suspicious_ips:
                self.alert_manager.generate_alert(
                    'HIGH', 
                    f"Suspicious IP detected: {src_ip}",
                    f"Source IP {src_ip} is in suspicious IP list"
                )
            
            # Track connection counts
            connection_key = f"{src_ip}:{dst_ip}"
            self.connection_counts[connection_key] += 1
            
            # Check for excessive connections
            if self.connection_counts[connection_key] > self.max_connections:
                self.alert_manager.generate_alert(
                    'MEDIUM',
                    f"Excessive connections detected from {src_ip}",
                    f"Connection count: {self.connection_counts[connection_key]}"
                )
            
            # Check for suspicious ports
            if TCP in packet:
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
                
                if dst_port in self.suspicious_ports:
                    self.alert_manager.generate_alert(
                        'HIGH',
                        f"Suspicious port access: {dst_port}",
                        f"From {src_ip}:{src_port} to {dst_ip}:{dst_port}"
                    )
            
            # Store packet info for analysis
            self.packet_history.append({
                'timestamp': time.time(),
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'protocol': 'TCP' if TCP in packet else 'UDP' if UDP in packet else 'Other'
            })
    
    def start_monitoring(self):
        """Start network monitoring"""
        print(f"{Fore.CYAN}Starting network monitoring...{Style.RESET_ALL}")
        try:
            sniff(
                iface=self.config['network']['interface'],
                prn=self.packet_callback,
                store=0,
                count=self.config['network']['packet_count'],
                timeout=self.config['network']['timeout']
            )
        except Exception as e:
            self.alert_manager.generate_alert('CRITICAL', f"Network monitoring error: {str(e)}")

class FileMonitor(FileSystemEventHandler):
    """Monitors file system changes for suspicious activity"""
    
    def __init__(self, config, alert_manager):
        self.config = config
        self.alert_manager = alert_manager
        self.suspicious_patterns = config['detection_rules']['file']['suspicious_patterns']
        self.max_file_size = config['detection_rules']['file']['max_file_size_mb'] * 1024 * 1024
    
    def on_created(self, event):
        """Handle file creation events"""
        if not event.is_directory:
            self.check_file(event.src_path, "created")
    
    def on_modified(self, event):
        """Handle file modification events"""
        if not event.is_directory:
            self.check_file(event.src_path, "modified")
    
    def on_deleted(self, event):
        """Handle file deletion events"""
        if not event.is_directory:
            self.alert_manager.generate_alert(
                'MEDIUM',
                f"File deleted: {event.src_path}",
                "File deletion detected"
            )
    
    def check_file(self, file_path, action):
        """Check file for suspicious content and size"""
        try:
            # Check file size
            if os.path.exists(file_path):
                file_size = os.path.getsize(file_path)
                if file_size > self.max_file_size:
                    self.alert_manager.generate_alert(
                        'MEDIUM',
                        f"Large file {action}: {file_path}",
                        f"Size: {file_size / (1024*1024):.2f} MB"
                    )
                
                # Check for suspicious patterns in file content
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                        for pattern in self.suspicious_patterns:
                            if pattern.lower() in content.lower():
                                self.alert_manager.generate_alert(
                                    'HIGH',
                                    f"Suspicious pattern found in {file_path}",
                                    f"Pattern: {pattern}"
                                )
                except Exception:
                    pass  # Skip files that can't be read as text
                    
        except Exception as e:
            self.alert_manager.generate_alert('LOW', f"Error checking file {file_path}: {str(e)}")

class ProcessMonitor:
    """Monitors system processes for suspicious activity"""
    
    def __init__(self, config, alert_manager):
        self.config = config
        self.alert_manager = alert_manager
        self.suspicious_processes = set(config['process_monitoring']['suspicious_processes'])
        self.suspicious_commands = set(config['detection_rules']['process']['suspicious_commands'])
        self.max_cpu = config['detection_rules']['process']['max_cpu_percent']
        self.max_memory = config['detection_rules']['process']['max_memory_percent']
    
    def check_processes(self):
        """Check all running processes for suspicious activity"""
        try:
            for proc in psutil.process_iter(['pid', 'name', 'cmdline', 'cpu_percent', 'memory_percent']):
                try:
                    proc_info = proc.info
                    
                    # Check for suspicious process names
                    if proc_info['name'] in self.suspicious_processes:
                        self.alert_manager.generate_alert(
                            'HIGH',
                            f"Suspicious process detected: {proc_info['name']}",
                            f"PID: {proc_info['pid']}"
                        )
                    
                    # Check for suspicious commands
                    if proc_info['cmdline']:
                        cmdline = ' '.join(proc_info['cmdline'])
                        for cmd in self.suspicious_commands:
                            if cmd in cmdline:
                                self.alert_manager.generate_alert(
                                    'CRITICAL',
                                    f"Suspicious command detected: {cmd}",
                                    f"Process: {proc_info['name']} (PID: {proc_info['pid']})"
                                )
                    
                    # Check resource usage
                    if proc_info['cpu_percent'] > self.max_cpu:
                        self.alert_manager.generate_alert(
                            'MEDIUM',
                            f"High CPU usage detected: {proc_info['name']}",
                            f"CPU: {proc_info['cpu_percent']:.1f}%"
                        )
                    
                    if proc_info['memory_percent'] > self.max_memory:
                        self.alert_manager.generate_alert(
                            'MEDIUM',
                            f"High memory usage detected: {proc_info['name']}",
                            f"Memory: {proc_info['memory_percent']:.1f}%"
                        )
                        
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
                    
        except Exception as e:
            self.alert_manager.generate_alert('CRITICAL', f"Process monitoring error: {str(e)}")

class IntrusionDetectionSystem:
    """Main IDS class that coordinates all monitoring components"""
    
    def __init__(self, config_file="config.yaml"):
        self.config_file = config_file
        self.load_config()
        self.alert_manager = AlertManager(self.config)
        self.network_monitor = NetworkMonitor(self.config, self.alert_manager)
        self.file_monitor = FileMonitor(self.config, self.alert_manager)
        self.process_monitor = ProcessMonitor(self.config, self.alert_manager)
        self.observer = None
        self.running = False
    
    def load_config(self):
        """Load configuration from YAML file"""
        try:
            with open(self.config_file, 'r') as f:
                self.config = yaml.safe_load(f)
        except FileNotFoundError:
            print(f"{Fore.RED}Configuration file {self.config_file} not found. Using default settings.{Style.RESET_ALL}")
            self.config = self.get_default_config()
        except yaml.YAMLError as e:
            print(f"{Fore.RED}Error parsing configuration file: {e}{Style.RESET_ALL}")
            sys.exit(1)
    
    def get_default_config(self):
        """Return default configuration"""
        return {
            'network': {'interface': 'any', 'packet_count': 100, 'timeout': 30},
            'file_monitoring': {'watch_directories': ['./logs'], 'file_extensions': ['.log', '.txt']},
            'process_monitoring': {'check_interval': 5, 'suspicious_processes': ['nmap', 'nc']},
            'detection_rules': {
                'network': {'suspicious_ports': [22, 23, 3389], 'max_connections_per_minute': 50, 'suspicious_ips': []},
                'file': {'suspicious_patterns': ['password', 'admin'], 'max_file_size_mb': 100},
                'process': {'max_cpu_percent': 80, 'max_memory_percent': 70, 'suspicious_commands': ['rm -rf']}
            },
            'alerts': {'log_file': './logs/ids_alerts.log', 'console_output': True, 'alert_levels': ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']},
            'logging': {'level': 'INFO', 'format': '%(asctime)s - %(levelname)s - %(message)s', 'file': './logs/ids.log', 'max_file_size_mb': 10, 'backup_count': 5}
        }
    
    def setup_directories(self):
        """Create necessary directories"""
        os.makedirs('./logs', exist_ok=True)
        for directory in self.config['file_monitoring']['watch_directories']:
            os.makedirs(directory, exist_ok=True)
    
    def start_file_monitoring(self):
        """Start file system monitoring"""
        self.observer = Observer()
        for directory in self.config['file_monitoring']['watch_directories']:
            if os.path.exists(directory):
                self.observer.schedule(self.file_monitor, directory, recursive=True)
        
        self.observer.start()
        print(f"{Fore.CYAN}File monitoring started for directories: {self.config['file_monitoring']['watch_directories']}{Style.RESET_ALL}")
    
    def start_process_monitoring(self):
        """Start process monitoring in a separate thread"""
        import threading
        
        def process_monitor_loop():
            while self.running:
                self.process_monitor.check_processes()
                time.sleep(self.config['process_monitoring']['check_interval'])
        
        process_thread = threading.Thread(target=process_monitor_loop, daemon=True)
        process_thread.start()
        print(f"{Fore.CYAN}Process monitoring started{Style.RESET_ALL}")
    
    def start(self):
        """Start the intrusion detection system"""
        print(f"{Fore.GREEN}Starting Intrusion Detection System...{Style.RESET_ALL}")
        
        self.setup_directories()
        self.running = True
        
        # Start file monitoring
        self.start_file_monitoring()
        
        # Start process monitoring
        self.start_process_monitoring()
        
        # Start network monitoring
        try:
            self.network_monitor.start_monitoring()
        except KeyboardInterrupt:
            print(f"\n{Fore.YELLOW}Shutting down IDS...{Style.RESET_ALL}")
        finally:
            self.stop()
    
    def stop(self):
        """Stop the intrusion detection system"""
        self.running = False
        if self.observer:
            self.observer.stop()
            self.observer.join()
        print(f"{Fore.GREEN}IDS stopped.{Style.RESET_ALL}")

if __name__ == "__main__":
    ids = IntrusionDetectionSystem()
    ids.start() 