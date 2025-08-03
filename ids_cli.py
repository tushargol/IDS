#!/usr/bin/env python3
"""
Command Line Interface for the Intrusion Detection System
Provides easy-to-use commands for managing the IDS
"""

import argparse
import sys
import os
import signal
import time
from ids_core import IntrusionDetectionSystem
from colorama import init, Fore, Style

# Initialize colorama
init()

class IDSCommandLineInterface:
    """Command line interface for the IDS"""
    
    def __init__(self):
        self.ids = None
        self.setup_signal_handlers()
    
    def setup_signal_handlers(self):
        """Setup signal handlers for graceful shutdown"""
        signal.signal(signal.SIGINT, self.signal_handler)
        signal.signal(signal.SIGTERM, self.signal_handler)
    
    def signal_handler(self, signum, frame):
        """Handle shutdown signals"""
        print(f"\n{Fore.YELLOW}Received shutdown signal. Stopping IDS...{Style.RESET_ALL}")
        if self.ids:
            self.ids.stop()
        sys.exit(0)
    
    def print_banner(self):
        """Print the IDS banner"""
        banner = """
╔══════════════════════════════════════════════════════════════╗
║                    INTRUSION DETECTION SYSTEM                ║
║                        Version 1.0                          ║
║                                                              ║
║  Features:                                                   ║
║  • Network Traffic Monitoring                               ║
║  • File System Monitoring                                   ║
║  • Process Monitoring                                       ║
║  • Real-time Alerting                                       ║
║  • Configurable Detection Rules                             ║
╚══════════════════════════════════════════════════════════════╝
        """
        print(f"{Fore.CYAN}{banner}{Style.RESET_ALL}")
    
    def start_monitoring(self, config_file="config.yaml"):
        """Start the IDS monitoring"""
        try:
            self.print_banner()
            print(f"{Fore.GREEN}Initializing Intrusion Detection System...{Style.RESET_ALL}")
            
            self.ids = IntrusionDetectionSystem(config_file)
            self.ids.start()
            
        except KeyboardInterrupt:
            print(f"\n{Fore.YELLOW}Monitoring stopped by user.{Style.RESET_ALL}")
        except Exception as e:
            print(f"{Fore.RED}Error starting IDS: {str(e)}{Style.RESET_ALL}")
            sys.exit(1)
    
    def show_status(self):
        """Show current IDS status"""
        print(f"{Fore.CYAN}=== IDS Status ==={Style.RESET_ALL}")
        
        # Check if logs directory exists
        if os.path.exists('./logs'):
            print(f"{Fore.GREEN}✓ Logs directory exists{Style.RESET_ALL}")
            
            # Check log files
            log_files = ['ids.log', 'ids_alerts.log']
            for log_file in log_files:
                log_path = f'./logs/{log_file}'
                if os.path.exists(log_path):
                    size = os.path.getsize(log_path)
                    print(f"{Fore.GREEN}✓ {log_file}: {size} bytes{Style.RESET_ALL}")
                else:
                    print(f"{Fore.YELLOW}⚠ {log_file}: Not found{Style.RESET_ALL}")
        else:
            print(f"{Fore.YELLOW}⚠ Logs directory not found{Style.RESET_ALL}")
        
        # Check configuration
        if os.path.exists('config.yaml'):
            print(f"{Fore.GREEN}✓ Configuration file found{Style.RESET_ALL}")
        else:
            print(f"{Fore.YELLOW}⚠ Configuration file not found{Style.RESET_ALL}")
        
        # Check dependencies
        try:
            import scapy
            print(f"{Fore.GREEN}✓ Scapy available{Style.RESET_ALL}")
        except ImportError:
            print(f"{Fore.RED}✗ Scapy not available{Style.RESET_ALL}")
        
        try:
            import psutil
            print(f"{Fore.GREEN}✓ psutil available{Style.RESET_ALL}")
        except ImportError:
            print(f"{Fore.RED}✗ psutil not available{Style.RESET_ALL}")
        
        try:
            import watchdog
            print(f"{Fore.GREEN}✓ watchdog available{Style.RESET_ALL}")
        except ImportError:
            print(f"{Fore.RED}✗ watchdog not available{Style.RESET_ALL}")
    
    def show_logs(self, log_type="all", lines=50):
        """Show recent logs"""
        log_files = {
            'main': './logs/ids.log',
            'alerts': './logs/ids_alerts.log'
        }
        
        if log_type == "all":
            files_to_show = log_files.values()
        elif log_type in log_files:
            files_to_show = [log_files[log_type]]
        else:
            print(f"{Fore.RED}Invalid log type. Use 'main', 'alerts', or 'all'{Style.RESET_ALL}")
            return
        
        for log_file in files_to_show:
            if os.path.exists(log_file):
                print(f"\n{Fore.CYAN}=== {os.path.basename(log_file)} ==={Style.RESET_ALL}")
                try:
                    with open(log_file, 'r') as f:
                        log_lines = f.readlines()
                        # Show last N lines
                        for line in log_lines[-lines:]:
                            print(line.rstrip())
                except Exception as e:
                    print(f"{Fore.RED}Error reading log file: {str(e)}{Style.RESET_ALL}")
            else:
                print(f"{Fore.YELLOW}Log file not found: {log_file}{Style.RESET_ALL}")
    
    def test_detection(self):
        """Test the detection system with simulated events"""
        print(f"{Fore.CYAN}=== Testing Detection System ==={Style.RESET_ALL}")
        
        # Create test IDS instance
        test_ids = IntrusionDetectionSystem()
        
        # Test alert generation
        print("Testing alert generation...")
        test_ids.alert_manager.generate_alert('LOW', 'Test alert - Low priority')
        test_ids.alert_manager.generate_alert('MEDIUM', 'Test alert - Medium priority')
        test_ids.alert_manager.generate_alert('HIGH', 'Test alert - High priority')
        test_ids.alert_manager.generate_alert('CRITICAL', 'Test alert - Critical priority')
        
        print(f"{Fore.GREEN}Alert generation test completed. Check logs for test alerts.{Style.RESET_ALL}")
    
    def show_help(self):
        """Show help information"""
        help_text = """
IDS Command Line Interface

Usage:
  python ids_cli.py [command] [options]

Commands:
  start [config]     Start the IDS monitoring (default: config.yaml)
  status             Show current IDS status
  logs [type] [n]   Show recent logs (type: main/alerts/all, n: number of lines)
  test               Test the detection system
  help               Show this help message

Examples:
  python ids_cli.py start                    # Start with default config
  python ids_cli.py start custom_config.yaml # Start with custom config
  python ids_cli.py status                   # Show system status
  python ids_cli.py logs alerts 20          # Show last 20 alert log lines
  python ids_cli.py logs all 100            # Show last 100 lines of all logs
  python ids_cli.py test                    # Test detection system

Configuration:
  The IDS uses config.yaml for configuration. You can modify this file
  to customize detection rules, monitoring settings, and alert levels.

Logs:
  - ids.log: Main system logs
  - ids_alerts.log: Security alerts and notifications

For more information, see the README.md file.
        """
        print(help_text)

def main():
    """Main CLI entry point"""
    parser = argparse.ArgumentParser(
        description="Intrusion Detection System Command Line Interface",
        add_help=False
    )
    
    parser.add_argument('command', nargs='?', default='start',
                       choices=['start', 'status', 'logs', 'test', 'help'],
                       help='Command to execute')
    
    parser.add_argument('--config', '-c', default='config.yaml',
                       help='Configuration file path')
    
    parser.add_argument('--lines', '-n', type=int, default=50,
                       help='Number of log lines to show')
    
    parser.add_argument('--type', '-t', default='all',
                       choices=['main', 'alerts', 'all'],
                       help='Type of logs to show')
    
    args = parser.parse_args()
    
    cli = IDSCommandLineInterface()
    
    if args.command == 'start':
        cli.start_monitoring(args.config)
    elif args.command == 'status':
        cli.show_status()
    elif args.command == 'logs':
        cli.show_logs(args.type, args.lines)
    elif args.command == 'test':
        cli.test_detection()
    elif args.command == 'help':
        cli.show_help()
    else:
        print(f"{Fore.RED}Unknown command: {args.command}{Style.RESET_ALL}")
        cli.show_help()

if __name__ == "__main__":
    main() 