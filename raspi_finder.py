import tkinter as tk
from tkinter import ttk, messagebox
import subprocess
import threading
import concurrent.futures
import socket
import re
import platform

# Known MAC address OUIs for Raspberry Pi Foundation
PI_OUIS = [
    "b8:27:eb",
    "dc:a6:32",
    "e4:5f:01",
    "28:cd:c1",
    "d8:3a:dd"
]

class RaspiFinderApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Raspberry Pi Finder")
        self.geometry("600x450")
        self.configure(padx=20, pady=20)
        
        # Header
        self.header_label = ttk.Label(self, text="Raspberry Pi Network Scanner", font=("Helvetica", 18, "bold"))
        self.header_label.pack(pady=(0, 15))
        
        # Tools frame
        self.tools_frame = ttk.Frame(self)
        self.tools_frame.pack(fill=tk.X, pady=5)
        
        self.scan_btn = ttk.Button(self.tools_frame, text="Scan Network", command=self.start_scan)
        self.scan_btn.pack(side=tk.LEFT)
        
        self.status_var = tk.StringVar()
        self.status_var.set("Ready. Click 'Scan Network' to start.")
        self.status_label = ttk.Label(self.tools_frame, textvariable=self.status_var, font=("Helvetica", 12, "italic"))
        self.status_label.pack(side=tk.LEFT, padx=15)
        
        # SSH settings
        self.ssh_frame = ttk.Frame(self)
        self.ssh_frame.pack(fill=tk.X, pady=10)
        
        ttk.Label(self.ssh_frame, text="SSH Username:").pack(side=tk.LEFT)
        self.username_var = tk.StringVar(value="pi")
        self.username_entry = ttk.Entry(self.ssh_frame, textvariable=self.username_var, width=15)
        self.username_entry.pack(side=tk.LEFT, padx=5)
        
        # Results
        self.results_frame = ttk.Frame(self)
        self.results_frame.pack(fill=tk.BOTH, expand=True, pady=5)
        
        columns = ("IP", "MAC", "Hostname", "Status")
        self.tree = ttk.Treeview(self.results_frame, columns=columns, show="headings", selectmode="browse")
        self.tree.heading("IP", text="IP Address")
        self.tree.heading("MAC", text="MAC Address")
        self.tree.heading("Hostname", text="Hostname")
        self.tree.heading("Status", text="Status")
        
        self.tree.column("IP", width=120, anchor=tk.CENTER)
        self.tree.column("MAC", width=150, anchor=tk.CENTER)
        self.tree.column("Hostname", width=150, anchor=tk.CENTER)
        self.tree.column("Status", width=100, anchor=tk.CENTER)
        
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        self.scrollbar = ttk.Scrollbar(self.results_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.configure(yscrollcommand=self.scrollbar.set)
        
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        
        # Connect Button
        self.connect_btn = ttk.Button(self, text="Connect via SSH", command=self.connect_ssh, state=tk.DISABLED)
        self.connect_btn.pack(pady=10)
        self.connect_btn_style = ttk.Style()
        self.connect_btn_style.configure("Accent.TButton", font=("Helvetica", 12, "bold"))
        self.connect_btn.configure(style="Accent.TButton")
        
        self.found_pis = []

    def on_select(self, event):
        if self.tree.selection():
            self.connect_btn.config(state=tk.NORMAL)
        else:
            self.connect_btn.config(state=tk.DISABLED)

    def get_local_ip(self):
        try:
            # Use UDP socket to external IP to determine default local interface IP
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception:
            return None

    def ping_ip(self, ip):
        # Determine exact ping arguments based on OS
        sys_name = platform.system()
        if sys_name == "Windows":
            cmd = ["ping", "-n", "1", "-w", "500", ip]
        elif sys_name == "Darwin":
            cmd = ["ping", "-c", "1", "-t", "1", ip]
        else:
            cmd = ["ping", "-c", "1", "-W", "1", ip]
            
        try:
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass

    def perform_scan(self):
        local_ip = self.get_local_ip()
        if not local_ip:
            self.update_status("Error: Could not determine local IP. Are you connected to a network?")
            self.after(0, lambda: self.scan_btn.config(state=tk.NORMAL))
            return
            
        ip_parts = local_ip.split('.')
        base_ip = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}."
        
        self.update_status(f"Ping sweeping subnet {base_ip}x ...")
        
        # Target all IPs in the /24 subnet (1 to 254)
        ips_to_ping = [f"{base_ip}{i}" for i in range(1, 255)]
        
        # Use ThreadPoolExecutor to perform concurrent ping sweeps quickly
        with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:
            executor.map(self.ping_ip, ips_to_ping)
            
        self.update_status("Pings complete. Analyzing ARP table...")
        
        try:
            if platform.system() == "Windows":
                arp_output = subprocess.check_output(["arp", "-a"]).decode(errors="ignore")
            else:
                arp_output = subprocess.check_output(["arp", "-a", "-n"]).decode(errors="ignore")
        except Exception as e:
            self.update_status(f"Error reading ARP: {e}")
            self.after(0, lambda: self.scan_btn.config(state=tk.NORMAL))
            return
            
        found_pis_temp = []
        
        # Parse ARP output to map IP -> MAC Address
        lines = arp_output.split('\n')
        for line in lines:
            line = line.lower()
            
            # Extract MAC address
            mac_match = re.search(r'([0-9a-f]{1,2}[:-][0-9a-f]{1,2}[:-][0-9a-f]{1,2}[:-][0-9a-f]{1,2}[:-][0-9a-f]{1,2}[:-][0-9a-f]{1,2})', line)
            # Extract IP address
            ip_match = re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', line)
            
            if mac_match and ip_match:
                mac = mac_match.group(1).replace('-', ':')
                # macOS arp drops leading zeros (e.g. 0:1:2:a:b:c => 00:01:02:0a:0b:0c)
                mac_parts = [p.zfill(2) for p in mac.split(':')]
                mac_normalized = ":".join(mac_parts)
                ip = ip_match.group(0)
                
                # Verify if MAC corresponds to Raspberry Pi Foundation
                for oui in PI_OUIS:
                    if mac_normalized.startswith(oui):
                        if not any(p[0] == ip for p in found_pis_temp):
                            found_pis_temp.append((ip, mac_normalized))
                        break

        def resolve_hostname(pi_info):
            ip, mac = pi_info
            try:
                hostname = socket.gethostbyaddr(ip)[0]
            except Exception:
                hostname = "Unknown"
            return (ip, mac, hostname)

        self.update_status("Resolving hostnames...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            self.found_pis = list(executor.map(resolve_hostname, found_pis_temp))
                        
        self.update_tree()
        msg = f"Scan complete. Found {len(self.found_pis)} Raspberry Pi(s)."
        if len(self.found_pis) == 0:
            msg += " (Make sure they are powered on & connected!)"
        self.update_status(msg)
        self.after(0, lambda: self.scan_btn.config(state=tk.NORMAL))

    def update_tree(self):
        def _clear_and_insert():
            # Clear existing items
            for item in self.tree.get_children():
                self.tree.delete(item)
            # Insert newly found Pis
            for ip, mac, hostname in self.found_pis:
                self.tree.insert("", tk.END, values=(ip, mac, hostname, "Found"))
        self.after(0, _clear_and_insert)

    def update_status(self, msg):
        def _set_status():
            self.status_var.set(msg)
        self.after(0, _set_status)

    def start_scan(self):
        self.scan_btn.config(state=tk.DISABLED)
        self.connect_btn.config(state=tk.DISABLED)
        self.tree.delete(*self.tree.get_children())
        self.status_var.set("Starting fast network scan (takes ~5 secs)...")
        # Run scan in a background thread to prevent UI freezing
        threading.Thread(target=self.perform_scan, daemon=True).start()

    def connect_ssh(self):
        selected_item = self.tree.selection()
        if not selected_item:
            return
            
        item_values = self.tree.item(selected_item[0], "values")
        if not item_values:
            return
            
        ip = item_values[0]
        user = self.username_var.get().strip()
        
        if not user:
            messagebox.showerror("Error", "Please enter an SSH username.", parent=self)
            return
            
        ssh_cmd = f"ssh {user}@{ip}"
        
        # Open an actual terminal window depending on OS so user can interact and type password
        if platform.system() == "Darwin": # macOS
            applescript = f'''
            tell application "Terminal"
                activate
                do script "{ssh_cmd}"
            end tell
            '''
            try:
                subprocess.Popen(["osascript", "-e", applescript])
            except Exception as e:
                messagebox.showerror("Error", f"Failed to open Terminal: {e}", parent=self)
        elif platform.system() == "Windows":
            try:
                subprocess.Popen(["cmd.exe", "/c", f"start cmd.exe /k {ssh_cmd}"])
            except Exception as e:
                messagebox.showerror("Error", f"Failed to open CMD: {e}", parent=self)
        else: # Linux
            try:
                # x-terminal-emulator is a debian/ubuntu standard alternative
                subprocess.Popen(["x-terminal-emulator", "-e", ssh_cmd])
            except Exception:
                try:
                    subprocess.Popen(["gnome-terminal", "--", "bash", "-c", f"{ssh_cmd}; exec bash"])
                except Exception:
                    messagebox.showerror("Error", "Unsupported OS for automatic terminal opening. Please ssh manually.", parent=self)

if __name__ == "__main__":
    app = RaspiFinderApp()
    app.mainloop()
