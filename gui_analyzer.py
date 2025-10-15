import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
from email_analyzer import analyze_email
import threading

class ModernPhishingAnalyzerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("🔍 Phishing Email Investigator")
        self.root.geometry("900x700")
        self.root.configure(bg="#f0f0f0")
        
        # Set style
        self.style = ttk.Style()
        self.style.configure('TFrame', background='#f0f0f0')
        self.style.configure('TLabel', background='#f0f0f0', font=('Arial', 10))
        self.style.configure('Title.TLabel', font=('Arial', 16, 'bold'), foreground='#2c3e50')
        self.style.configure('Analyze.TButton', font=('Arial', 12, 'bold'), background='#3498db')
        self.style.configure('Browse.TButton', font=('Arial', 10), background='#95a5a6')
        
        self.create_widgets()

    def create_widgets(self):
        # Main container
        main_frame = ttk.Frame(self.root, padding="20")
        main_frame.pack(fill=tk.BOTH, expand=True)

        # Header
        header_frame = ttk.Frame(main_frame)
        header_frame.pack(fill=tk.X, pady=(0, 20))
        
        ttk.Label(header_frame, text="🔍 Phishing Email Investigator", style='Title.TLabel').pack()
        ttk.Label(header_frame, text="Analyze suspicious emails for phishing attempts", 
                 font=('Arial', 10), foreground='#7f8c8d').pack()

        # File selection section
        file_frame = ttk.LabelFrame(main_frame, text="📁 Email File Selection", padding="15")
        file_frame.pack(fill=tk.X, pady=(0, 20))

        file_input_frame = ttk.Frame(file_frame)
        file_input_frame.pack(fill=tk.X)

        self.file_path = ttk.Entry(file_input_frame, font=('Arial', 10))
        self.file_path.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))

        ttk.Button(file_input_frame, text="Browse", command=self.browse_file, 
                  style='Browse.TButton').pack(side=tk.RIGHT)

        # Analyze button
        self.analyze_btn = ttk.Button(main_frame, text="🚀 Analyze Email", 
                                     command=self.start_analysis, style='Analyze.TButton')
        self.analyze_btn.pack(pady=10)

        # Progress bar
        self.progress = ttk.Progressbar(main_frame, mode='indeterminate')
        
        # Results section
        results_frame = ttk.LabelFrame(main_frame, text="📊 Analysis Results", padding="15")
        results_frame.pack(fill=tk.BOTH, expand=True)

        # Create notebook for tabbed results
        self.notebook = ttk.Notebook(results_frame)
        self.notebook.pack(fill=tk.BOTH, expand=True)

        # Summary tab
        summary_tab = ttk.Frame(self.notebook)
        self.notebook.add(summary_tab, text="Summary")

        self.summary_text = scrolledtext.ScrolledText(summary_tab, wrap=tk.WORD, 
                                                     font=('Consolas', 10), bg='#2c3e50', fg='white')
        self.summary_text.pack(fill=tk.BOTH, expand=True)

        # Details tab
        details_tab = ttk.Frame(self.notebook)
        self.notebook.add(details_tab, text="Details")

        self.details_text = scrolledtext.ScrolledText(details_tab, wrap=tk.WORD, 
                                                     font=('Consolas', 9))
        self.details_text.pack(fill=tk.BOTH, expand=True)

        # Status bar
        self.status_var = tk.StringVar()
        self.status_var.set("Ready to analyze")
        status_bar = ttk.Label(self.root, textvariable=self.status_var, 
                              relief=tk.SUNKEN, anchor=tk.W)
        status_bar.pack(side=tk.BOTTOM, fill=tk.X)

        # Configure text tags
        self.configure_text_tags()

    def configure_text_tags(self):
        # Summary text tags
        self.summary_text.tag_config('header', font=('Arial', 12, 'bold'), foreground='#3498db')
        self.summary_text.tag_config('good', foreground='#27ae60')
        self.summary_text.tag_config('bad', foreground='#e74c3c')
        self.summary_text.tag_config('warning', foreground='#f39c12')
        self.summary_text.tag_config('info', foreground='#95a5a6')

        # Details text tags
        self.details_text.tag_config('header', font=('Arial', 11, 'bold'), foreground='#2c3e50')
        self.details_text.tag_config('malicious', foreground='#e74c3c')
        self.details_text.tag_config('clean', foreground='#27ae60')

    def browse_file(self):
        filepath = filedialog.askopenfilename(
            title="Select Email File",
            filetypes=[("EML files", "*.eml"), ("All files", "*.*")]
        )
        if filepath:
            self.file_path.delete(0, tk.END)
            self.file_path.insert(0, filepath)
            self.status_var.set(f"Selected: {filepath}")

    def start_analysis(self):
        filepath = self.file_path.get()
        if not filepath:
            messagebox.showwarning("Warning", "Please select an email file first!")
            return

        # Disable button and show progress
        self.analyze_btn.config(state='disabled')
        self.progress.pack(pady=5)
        self.progress.start()
        self.status_var.set("Analyzing email...")

        # Run analysis in separate thread to keep GUI responsive
        thread = threading.Thread(target=self.analyze, args=(filepath,))
        thread.daemon = True
        thread.start()

    def analyze(self, filepath):
        try:
            results = analyze_email(filepath)
            self.root.after(0, lambda: self.display_results(results, filepath))
        except Exception as e:
            self.root.after(0, lambda: self.show_error(str(e)))
        finally:
            self.root.after(0, self.analysis_complete)

    def analysis_complete(self):
        self.progress.stop()
        self.progress.pack_forget()
        self.analyze_btn.config(state='normal')
        self.status_var.set("Analysis complete")

    def show_error(self, error_msg):
        messagebox.showerror("Analysis Error", f"Failed to analyze email:\n{error_msg}")
        self.status_var.set("Analysis failed")

    def display_results(self, results, filepath):
        if not results:
            self.summary_text.insert(tk.END, "❌ Analysis failed. Invalid email file.", 'bad')
            return

        # Clear previous results
        self.summary_text.delete(1.0, tk.END)
        self.details_text.delete(1.0, tk.END)

        # Summary tab
        self.summary_text.insert(tk.END, "🔍 PHISHING ANALYSIS SUMMARY\n\n", 'header')
        
        # Risk assessment
        malicious_count = sum(1 for link in results['links'] if link['is_malicious'])
        risk_level = "HIGH" if malicious_count > 0 else "LOW"
        risk_color = 'bad' if risk_level == "HIGH" else 'good'
        
        self.summary_text.insert(tk.END, "📈 Risk Level: ", 'info')
        self.summary_text.insert(tk.END, f"{risk_level}\n", risk_color)
        
        self.summary_text.insert(tk.END, f"📧 File: {filepath}\n", 'info')
        self.summary_text.insert(tk.END, f"👤 From: {results['headers'].get('From', 'Unknown')}\n", 'info')
        self.summary_text.insert(tk.END, f"📋 Subject: {results['headers'].get('Subject', 'No Subject')}\n\n", 'info')

        # Quick stats
        self.summary_text.insert(tk.END, "📊 Quick Stats:\n", 'header')
        self.summary_text.insert(tk.END, f"• Malicious Links: {malicious_count}\n", 'bad' if malicious_count > 0 else 'good')
        self.summary_text.insert(tk.END, f"• Suspicious Keywords: {len(results['suspicious_keywords'])}\n", 
                               'warning' if results['suspicious_keywords'] else 'good')
        self.summary_text.insert(tk.END, f"• Attachments: {'Yes' if results['attachments'] else 'No'}\n\n",
                               'warning' if results['attachments'] else 'good')

        # Recommendation
        self.summary_text.insert(tk.END, "💡 Recommendation:\n", 'header')
        if malicious_count > 0:
            self.summary_text.insert(tk.END, "❌ This email appears to be phishing. Do not click any links!\n", 'bad')
        else:
            self.summary_text.insert(tk.END, "✅ No obvious phishing indicators detected.\n", 'good')

        # Details tab
        self.details_text.insert(tk.END, "📋 DETAILED ANALYSIS\n\n", 'header')
        
        # Headers
        self.details_text.insert(tk.END, "📩 Email Headers:\n", 'header')
        for key, value in results['headers'].items():
            self.details_text.insert(tk.END, f"{key}: {value}\n")
        self.details_text.insert(tk.END, "\n")

        # Links
        self.details_text.insert(tk.END, "🔗 Links Analysis:\n", 'header')
        for link in results['links']:
            status_tag = 'malicious' if link['is_malicious'] else 'clean'
            status = "🚨 MALICIOUS" if link['is_malicious'] else "✅ CLEAN"
            self.details_text.insert(tk.END, f"{status}: {link['url']}\n", status_tag)
            self.details_text.insert(tk.END, f"   Domain: {link['domain']}\n\n")

        # Keywords
        self.details_text.insert(tk.END, "🔍 Suspicious Keywords:\n", 'header')
        if results['suspicious_keywords']:
            for keyword in results['suspicious_keywords']:
                self.details_text.insert(tk.END, f"• {keyword}\n")
        else:
            self.details_text.insert(tk.END, "None detected\n")

        # Switch to summary tab
        self.notebook.select(0)

if __name__ == "__main__":
    root = tk.Tk()
    app = ModernPhishingAnalyzerGUI(root)
    
    # Center window on screen
    root.eval('tk::PlaceWindow . center')
    
    root.mainloop()                                             