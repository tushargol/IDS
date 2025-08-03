#!/usr/bin/env python3
"""
Simple startup script for the Intrusion Detection System
Provides an easy way to run the IDS with basic options
"""

import sys
import os
from ids_cli import IDSCommandLineInterface

def main():
    """Simple startup function"""
    print("Intrusion Detection System - Quick Start")
    print("=" * 40)
    
    if len(sys.argv) > 1:
        # If arguments provided, pass them to the CLI
        from ids_cli import main as cli_main
        cli_main()
    else:
        # Interactive mode
        cli = IDSCommandLineInterface()
        
        print("Choose an option:")
        print("1. Start IDS monitoring")
        print("2. Check system status")
        print("3. View recent logs")
        print("4. Test detection system")
        print("5. Show help")
        print("6. Exit")
        
        while True:
            try:
                choice = input("\nEnter your choice (1-6): ").strip()
                
                if choice == "1":
                    print("\nStarting IDS...")
                    cli.start_monitoring()
                    break
                elif choice == "2":
                    cli.show_status()
                elif choice == "3":
                    lines = input("Number of log lines to show (default 20): ").strip()
                    lines = int(lines) if lines.isdigit() else 20
                    cli.show_logs("all", lines)
                elif choice == "4":
                    cli.test_detection()
                elif choice == "5":
                    cli.show_help()
                elif choice == "6":
                    print("Goodbye!")
                    break
                else:
                    print("Invalid choice. Please enter a number between 1-6.")
                    
            except KeyboardInterrupt:
                print("\nExiting...")
                break
            except Exception as e:
                print(f"Error: {str(e)}")

if __name__ == "__main__":
    main() 