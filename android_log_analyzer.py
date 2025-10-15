#!/usr/bin/env python3
"""
Android Device Log Analyzer
Analyzes Android logcat output to diagnose common problems
"""

import re
import subprocess
import sys
from collections import defaultdict, Counter
from datetime import datetime

class AndroidLogAnalyzer:
    def __init__(self, log_file=None):
        self.log_file = log_file
        self.errors = []
        self.warnings = []
        self.crashes = []
        self.anrs = []  # Application Not Responding
        self.stats = defaultdict(int)
        
    def capture_logcat(self, device_id=None, lines=1000):
        """Capture logcat from connected Android device"""
        try:
            cmd = ['adb']
            if device_id:
                cmd.extend(['-s', device_id])
            cmd.extend(['logcat', '-d', '-t', str(lines)])
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if result.returncode == 0:
                return result.stdout
            else:
                print(f"Error capturing logcat: {result.stderr}")
                return None
        except FileNotFoundError:
            print("ERROR: adb not found. Please install Android SDK Platform Tools")
            return None
        except subprocess.TimeoutExpired:
            print("ERROR: Timeout while capturing logs")
            return None
    
    def read_log_file(self):
        """Read log from file"""
        try:
            with open(self.log_file, 'r', encoding='utf-8', errors='ignore') as f:
                return f.read()
        except Exception as e:
            print(f"Error reading file: {e}")
            return None
    
    def parse_log_line(self, line):
        """Parse a single logcat line"""
        # Android logcat format: timestamp PID TID LEVEL TAG: message
        pattern = r'(\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+(\d+)\s+(\d+)\s+([VDIWEF])\s+(.+?):\s+(.*)'
        match = re.match(pattern, line)
        
        if match:
            return {
                'timestamp': match.group(1),
                'pid': match.group(2),
                'tid': match.group(3),
                'level': match.group(4),
                'tag': match.group(5),
                'message': match.group(6)
            }
        return None
    
    def analyze_logs(self, log_content):
        """Analyze log content for issues"""
        if not log_content:
            return
        
        lines = log_content.split('\n')
        self.reboot_causes = []
        self.kernel_panics = []
        self.thermal_issues = []
        self.battery_shutdowns = []
        self.system_server_crashes = []
        self.watchdog_timeouts = []
        
        for i, line in enumerate(lines):
            parsed = self.parse_log_line(line)
            if not parsed:
                # Check for kernel messages (different format)
                if 'kernel' in line.lower() or 'panic' in line.lower():
                    self.kernel_panics.append({
                        'line': i + 1,
                        'message': line.strip()
                    })
                continue
            
            level = parsed['level']
            tag = parsed['tag']
            msg = parsed['message']
            
            # Count by level
            self.stats[f'level_{level}'] += 1
            
            # REBOOT/RESTART DETECTION
            # Boot reason detection
            if 'boot_reason' in msg.lower() or 'reboot' in msg.lower():
                self.reboot_causes.append({
                    'line': i + 1,
                    'tag': tag,
                    'message': msg,
                    'timestamp': parsed['timestamp']
                })
            
            # Kernel panic detection
            if 'kernel panic' in msg.lower() or 'panic' in tag.lower():
                self.kernel_panics.append({
                    'line': i + 1,
                    'tag': tag,
                    'message': msg,
                    'timestamp': parsed['timestamp']
                })
            
            # Watchdog timeout (common cause of reboots)
            if 'watchdog' in msg.lower() or 'WATCHDOG' in msg:
                self.watchdog_timeouts.append({
                    'line': i + 1,
                    'tag': tag,
                    'message': msg,
                    'timestamp': parsed['timestamp']
                })
            
            # System server crash (causes reboot)
            if 'system_server' in tag.lower() and level == 'E':
                self.system_server_crashes.append({
                    'line': i + 1,
                    'message': msg,
                    'timestamp': parsed['timestamp']
                })
            
            # Thermal shutdown
            if 'thermal' in tag.lower() or 'temperature' in msg.lower():
                if level in ['W', 'E'] or 'shutdown' in msg.lower():
                    self.thermal_issues.append({
                        'line': i + 1,
                        'tag': tag,
                        'message': msg,
                        'timestamp': parsed['timestamp']
                    })
            
            # Battery-related shutdown
            if ('battery' in tag.lower() or 'power' in tag.lower()) and \
               ('shutdown' in msg.lower() or 'critical' in msg.lower()):
                self.battery_shutdowns.append({
                    'line': i + 1,
                    'tag': tag,
                    'message': msg,
                    'timestamp': parsed['timestamp']
                })
            
            # Detect errors
            if level == 'E':
                self.errors.append({
                    'line': i + 1,
                    'tag': tag,
                    'message': msg,
                    'timestamp': parsed['timestamp']
                })
            
            # Detect warnings
            elif level == 'W':
                self.warnings.append({
                    'line': i + 1,
                    'tag': tag,
                    'message': msg,
                    'timestamp': parsed['timestamp']
                })
            
            # Detect crashes
            if 'FATAL EXCEPTION' in msg or 'AndroidRuntime' in tag and level == 'E':
                crash_info = self._extract_crash_info(lines, i)
                self.crashes.append(crash_info)
            
            # Detect ANRs
            if 'ANR in' in msg or 'ActivityManager' in tag and 'ANR' in msg:
                self.anrs.append({
                    'line': i + 1,
                    'message': msg,
                    'timestamp': parsed['timestamp']
                })
            
            # Common issues
            if 'OutOfMemoryError' in msg:
                self.stats['memory_errors'] += 1
            if 'NetworkException' in msg or 'SocketException' in msg:
                self.stats['network_errors'] += 1
            if 'PermissionDenied' in msg or 'SecurityException' in msg:
                self.stats['permission_errors'] += 1
            if 'Battery' in tag and level in ['W', 'E']:
                self.stats['battery_issues'] += 1
    
    def _extract_crash_info(self, lines, start_idx):
        """Extract crash stack trace"""
        crash = {
            'line': start_idx + 1,
            'stacktrace': []
        }
        
        # Get next 20 lines for stack trace
        for i in range(start_idx, min(start_idx + 20, len(lines))):
            line = lines[i]
            crash['stacktrace'].append(line)
            if 'Caused by:' in line or len(crash['stacktrace']) > 15:
                break
        
        return crash
    
    def generate_report(self):
        """Generate diagnostic report"""
        print("=" * 70)
        print("ANDROID DEVICE RESTART DIAGNOSIS REPORT")
        print("=" * 70)
        print()
        
        # RESTART/REBOOT ANALYSIS - MOST IMPORTANT SECTION
        print("🔄 RESTART/REBOOT ANALYSIS")
        print("=" * 70)
        
        restart_found = False
        
        if self.reboot_causes:
            print(f"\n🔴 REBOOT DETECTED: {len(self.reboot_causes)} entries found")
            restart_found = True
            for entry in self.reboot_causes:
                print(f"\n  [{entry['timestamp']}] {entry['tag']}")
                print(f"  📋 {entry['message']}")
        
        if self.kernel_panics:
            print(f"\n💀 KERNEL PANIC DETECTED: {len(self.kernel_panics)} entries")
            print("  ⚠️  This is a CRITICAL system crash!")
            restart_found = True
            for panic in self.kernel_panics[:3]:
                print(f"  Line {panic['line']}: {panic['message'][:100]}")
        
        if self.watchdog_timeouts:
            print(f"\n⏰ WATCHDOG TIMEOUT: {len(self.watchdog_timeouts)} detected")
            print("  ⚠️  System became unresponsive and was force-restarted")
            restart_found = True
            for wd in self.watchdog_timeouts[:3]:
                print(f"  [{wd['timestamp']}] {wd['message'][:80]}")
        
        if self.system_server_crashes:
            print(f"\n⚙️  SYSTEM SERVER CRASH: {len(self.system_server_crashes)} detected")
            print("  ⚠️  Android's core service crashed (causes automatic restart)")
            restart_found = True
            for crash in self.system_server_crashes[:3]:
                print(f"  [{crash['timestamp']}] {crash['message'][:80]}")
        
        if self.thermal_issues:
            print(f"\n🌡️  THERMAL ISSUES: {len(self.thermal_issues)} detected")
            print("  ⚠️  Overheating may cause automatic shutdown/restart")
            restart_found = True
            for thermal in self.thermal_issues[:3]:
                print(f"  [{thermal['timestamp']}] {thermal['tag']}: {thermal['message'][:60]}")
        
        if self.battery_shutdowns:
            print(f"\n🔋 BATTERY-RELATED SHUTDOWN: {len(self.battery_shutdowns)} detected")
            restart_found = True
            for batt in self.battery_shutdowns[:3]:
                print(f"  [{batt['timestamp']}] {batt['message'][:80]}")
        
        if not restart_found:
            print("\n⚠️  No obvious restart indicators found in these logs.")
            print("  Possible reasons:")
            print("  • Logs may not include the restart event")
            print("  • Need to capture logs immediately after reboot")
            print("  • Hardware issue not logged by software")
            print("\n  💡 Try: adb logcat -b all > full_log.txt")
            print("     (captures all log buffers including kernel)")
        
        print()
        print("=" * 70)
        
        # Summary statistics
        print("\n📊 LOG STATISTICS")
        print("-" * 70)
        print(f"Verbose messages: {self.stats.get('level_V', 0)}")
        print(f"Debug messages:   {self.stats.get('level_D', 0)}")
        print(f"Info messages:    {self.stats.get('level_I', 0)}")
        print(f"Warnings:         {self.stats.get('level_W', 0)}")
        print(f"Errors:           {self.stats.get('level_E', 0)}")
        print(f"Fatal errors:     {self.stats.get('level_F', 0)}")
        print()
        
        # Critical issues
        print("🚨 OTHER CRITICAL ISSUES")
        print("-" * 70)
        
        if self.crashes:
            print(f"\n⛔ APP CRASHES: {len(self.crashes)}")
            for i, crash in enumerate(self.crashes[:2], 1):
                print(f"\n  Crash #{i} at line {crash['line']}:")
                for line in crash['stacktrace'][:5]:
                    print(f"    {line.strip()}")
        
        if self.anrs:
            print(f"\n⏱️  ANRs (App Not Responding): {len(self.anrs)}")
            for anr in self.anrs[:2]:
                print(f"  Line {anr['line']}: {anr['message'][:80]}")
        
        if not self.crashes and not self.anrs:
            print("✅ No app crashes or ANRs detected")
        
        print()
        
        # Common problems
        print("⚠️  OTHER PROBLEMS")
        print("-" * 70)
        
        if self.stats['memory_errors'] > 0:
            print(f"❌ Memory Errors: {self.stats['memory_errors']} (OutOfMemoryError)")
            print("   → May cause instability and crashes")
        
        if self.stats['network_errors'] > 0:
            print(f"🌐 Network Errors: {self.stats['network_errors']}")
        
        if self.stats['permission_errors'] > 0:
            print(f"🔒 Permission Errors: {self.stats['permission_errors']}")
        
        if all(v == 0 for k, v in self.stats.items() if k.endswith('_errors') or k.endswith('_issues')):
            print("✅ No other problems detected")
        
        print()
        
        # Recommendations
        print("💡 RECOMMENDATIONS")
        print("=" * 70)
        if self.thermal_issues:
            print("• Device is overheating - check ventilation and remove case")
            print("• Close resource-intensive apps")
            print("• Avoid using device while charging")
        
        if self.battery_shutdowns:
            print("• Battery may be failing - consider replacement")
            print("• Check battery health in settings")
        
        if self.kernel_panics or self.watchdog_timeouts:
            print("• Serious system-level issue detected")
            print("• Try factory reset (backup data first)")
            print("• May require firmware update or repair")
        
        if self.stats['memory_errors'] > 5:
            print("• Memory issues detected - close background apps")
            print("• Clear app cache and data")
            print("• Uninstall unused apps")
        
        if restart_found:
            print("\n📱 To capture better restart diagnostics:")
            print("  1. Run: adb logcat -b all -c  (clear logs)")
            print("  2. Wait for the device to restart")
            print("  3. Immediately run: adb logcat -b all -d > restart_log.txt")
            print("  4. Analyze restart_log.txt with this tool")
        
        print()
        print("=" * 70)
        print("Analysis complete!")
        print("=" * 70)
    
    def save_report(self, filename):
        """Save detailed report to file"""
        with open(filename, 'w') as f:
            f.write("ANDROID LOG ANALYSIS DETAILED REPORT\n")
            f.write("=" * 70 + "\n\n")
            
            f.write("ALL ERRORS:\n")
            for err in self.errors:
                f.write(f"Line {err['line']}: [{err['timestamp']}] {err['tag']}\n")
                f.write(f"  {err['message']}\n\n")
            
            f.write("\n" + "=" * 70 + "\n")
            f.write("ALL CRASHES:\n")
            for crash in self.crashes:
                f.write(f"\nCrash at line {crash['line']}:\n")
                f.write('\n'.join(crash['stacktrace']))
                f.write("\n")
        
        print(f"Detailed report saved to: {filename}")


def main():
    print("Android Device RESTART Diagnostic Tool")
    print("=" * 70)
    print("This tool helps diagnose why your device is restarting automatically")
    print("=" * 70)
    print()
    
    analyzer = AndroidLogAnalyzer()
    
    # Ask user for input method
    print("Choose log source:")
    print("1. Capture from connected device (requires adb)")
    print("2. Read from log file")
    print("3. Capture ALL logs including kernel (RECOMMENDED for restart diagnosis)")
    
    choice = input("\nEnter choice (1, 2, or 3): ").strip()
    
    log_content = None
    
    if choice == '1':
        device_id = input("Enter device ID (or press Enter for default): ").strip()
        device_id = device_id if device_id else None
        
        lines = input("Number of log lines to capture (default 5000): ").strip()
        lines = int(lines) if lines.isdigit() else 5000
        
        print(f"\nCapturing {lines} lines from device...")
        log_content = analyzer.capture_logcat(device_id, lines)
        
    elif choice == '2':
        log_file = input("Enter log file path: ").strip()
        analyzer.log_file = log_file
        print(f"\nReading from {log_file}...")
        log_content = analyzer.read_log_file()
    
    elif choice == '3':
        print("\n⚠️  This will capture ALL log buffers including kernel logs")
        device_id = input("Enter device ID (or press Enter for default): ").strip()
        device_id = device_id if device_id else None
        
        lines = input("Number of log lines to capture (default 5000): ").strip()
        lines = int(lines) if lines.isdigit() else 5000
        
        print(f"\nCapturing ALL logs from device...")
        try:
            cmd = ['adb']
            if device_id:
                cmd.extend(['-s', device_id])
            # -b all captures all buffers: main, system, crash, kernel
            cmd.extend(['logcat', '-b', 'all', '-d', '-t', str(lines)])
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if result.returncode == 0:
                log_content = result.stdout
                print("✅ Successfully captured all logs including kernel buffer")
            else:
                print(f"Error: {result.stderr}")
        except Exception as e:
            print(f"Error capturing logs: {e}")
    
    else:
        print("Invalid choice")
        sys.exit(1)
    
    if log_content:
        print("Analyzing logs for restart causes...\n")
        analyzer.analyze_logs(log_content)
        analyzer.generate_report()
        
        # Offer to save detailed report
        save = input("\nSave detailed report to file? (y/n): ").strip().lower()
        if save == 'y':
            filename = input("Enter filename (default: restart_diagnosis.txt): ").strip()
            filename = filename if filename else "restart_diagnosis.txt"
            analyzer.save_report(filename)
    else:
        print("Failed to get log content")
        print("\n💡 Tips for troubleshooting:")
        print("1. Make sure USB debugging is enabled")
        print("2. Check the device appears in 'adb devices'")
        print("3. Try: adb kill-server && adb start-server")
        sys.exit(1)


if __name__ == "__main__":
    main()