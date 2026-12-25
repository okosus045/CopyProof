"""Native desktop frontend for transfer verification."""
from __future__ import annotations
import tkinter as tk
from tkinter import ttk,filedialog,messagebox
from pathlib import Path
import threading,queue,time
from .core import inventory,compare,compare_folders,load_manifest,save_new,render,Cancelled

BG,PANEL,TEXT,MUTED,ACCENT,BORDER="#131820","#1a222e","#eef4fb","#95a7be","#2d79dc","#33445b"
class Window:
    def __init__(self,root):
        self.root=root;self.mode=tk.StringVar(value="compare")
        self.source=tk.StringVar();self.destination=tk.StringVar()
        self.status=tk.StringVar(value="Local only  •  No source or destination data changed")
        self.summary=tk.StringVar(value="READY FOR VERIFICATION")
        self.event=None;self.report=None;self.results=queue.Queue();self.latest=None
        root.title("CopyProof");root.geometry("1000x700");root.minsize(720,500)
        root.configure(background=BG);root.option_add("*Font","{Segoe UI} 10")
        self.theme()
        frame=ttk.Frame(root,padding=20);frame.pack(fill="both",expand=True)
        ttk.Label(frame,text="COPYPROOF",style="Kicker.TLabel").pack(anchor="w")
        ttk.Label(frame,text="Did every file arrive intact?",style="Title.TLabel").pack(anchor="w",pady=(2,3))
        ttk.Label(frame,text="Compare source and destination, or use a portable SHA-256 manifest.",style="Muted.TLabel").pack(anchor="w",pady=(0,12))
        modes=ttk.Frame(frame);modes.pack(fill="x",pady=(0,8))
        for name,value in (("Compare folders","compare"),("Create manifest","manifest"),("Verify manifest","verify")):
            ttk.Radiobutton(modes,text=name,value=value,variable=self.mode,command=self.mode_changed).pack(side="left",padx=(0,12))
        card=ttk.Frame(frame,style="Card.TFrame",padding=(14,12));card.pack(fill="x")
        row=ttk.Frame(card,style="Card.TFrame");row.pack(fill="x",pady=4)
        self.source_label=ttk.Label(row,text="Source",width=14,style="Card.TLabel");self.source_label.pack(side="left")
        ttk.Entry(row,textvariable=self.source).pack(side="left",fill="x",expand=True,ipady=4,padx=6)
        ttk.Button(row,text="Browse…",command=self.pick_source).pack(side="left")
        self.destrow=ttk.Frame(card,style="Card.TFrame");self.destrow.pack(fill="x",pady=4)
        ttk.Label(self.destrow,text="Destination",width=14,style="Card.TLabel").pack(side="left")
        ttk.Entry(self.destrow,textvariable=self.destination).pack(side="left",fill="x",expand=True,ipady=4,padx=6)
        ttk.Button(self.destrow,text="Browse…",command=self.pick_destination).pack(side="left")
        toolbar=ttk.Frame(frame);toolbar.pack(fill="x",pady=(12,15))
        self.start=ttk.Button(toolbar,text="Verify transfer",command=self.run,style="Accent.TButton")
        self.start.pack(side="left",padx=(0,6))
        self.stop=ttk.Button(toolbar,text="Cancel",command=self.cancel,state="disabled")
        self.stop.pack(side="left",padx=(0,6))
        self.export=ttk.Button(toolbar,text="Save JSON report",command=self.save,state="disabled");self.export.pack(side="left")
        self.progress=ttk.Progressbar(toolbar,mode="indeterminate",length=120);self.progress.pack(side="right")
        ttk.Label(frame,textvariable=self.summary,style="Kicker.TLabel").pack(anchor="w",pady=(0,6))
        split=ttk.Panedwindow(frame,orient="vertical");split.pack(fill="both",expand=True)
        pane=ttk.Frame(split,style="Card.TFrame");split.add(pane,weight=3)
        self.tree=ttk.Treeview(pane,show="headings",columns=("kind","path"),height=7)
        self.tree.heading("kind",text="Finding");self.tree.column("kind",width=205,minwidth=100,stretch=False)
        self.tree.heading("path",text="Relative path");self.tree.column("path",width=600,minwidth=100)
        self.tree.tag_configure("risk",foreground="#ff9a91");self.tree.tag_configure("warning",foreground="#ffd18a")
        scroll=ttk.Scrollbar(pane,command=self.tree.yview);self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right",fill="y");self.tree.pack(side="left",fill="both",expand=True)
        self.tree.bind("<<TreeviewSelect>>",self.select)
        details=ttk.Frame(split,style="Card.TFrame",padding=(10,8));split.add(details,weight=2)
        ttk.Label(details,text="Details",style="Card.TLabel").pack(anchor="w")
        self.details=tk.Text(details,wrap="word",state="disabled",font=("Consolas",10),background=PANEL,foreground=TEXT,insertbackground=TEXT,relief="flat",height=6,padx=4,pady=4,highlightthickness=0)
        bar=ttk.Scrollbar(details,command=self.details.yview);self.details.configure(yscrollcommand=bar.set)
        bar.pack(side="right",fill="y");self.details.pack(side="left",fill="both",expand=True)
        ttk.Label(frame,textvariable=self.status,style="Muted.TLabel").pack(anchor="w",pady=(9,0))
        self.detail("Choose two separate folders or create a manifest before transferring data.")
        root.protocol("WM_DELETE_WINDOW",self.close)

    def theme(self):
        s=ttk.Style(self.root);s.theme_use("clam")
        s.configure(".",background=BG,foreground=TEXT,font=("Segoe UI",10));s.configure("Card.TFrame",background=PANEL);s.configure("Card.TLabel",background=PANEL,foreground=TEXT)
        s.configure("Title.TLabel",font=("Segoe UI",24,"bold"),foreground=TEXT);s.configure("Kicker.TLabel",font=("Segoe UI",10,"bold"),foreground="#77adff");s.configure("Muted.TLabel",foreground=MUTED)
        s.configure("TButton",background=PANEL,foreground=TEXT,bordercolor=BORDER,padding=(10,7),relief="flat");s.map("TButton",background=[("active","#29384b"),("disabled",BG)],foreground=[("disabled",MUTED)])
        s.configure("Accent.TButton",background=ACCENT,foreground="#ffffff",bordercolor=ACCENT);s.map("Accent.TButton",background=[("active","#438eed"),("disabled","#38546f")])
        s.configure("TEntry",fieldbackground="#101620",foreground=TEXT,insertcolor=TEXT,bordercolor=BORDER,padding=6)
        s.configure("Treeview",background=PANEL,fieldbackground=PANEL,foreground=TEXT,bordercolor=BORDER,rowheight=29);s.configure("Treeview.Heading",background="#263345",foreground=TEXT,font=("Segoe UI",10,"bold"),padding=5)
        s.map("Treeview",background=[("selected","#344d6b")],foreground=[("selected",TEXT)])
        s.configure("TPanedwindow",background=BG);s.configure("Horizontal.TProgressbar",background=ACCENT,troughcolor=PANEL,bordercolor=PANEL)
    def detail(self,text):
        self.details.configure(state="normal");self.details.delete("1.0","end");self.details.insert("1.0",text);self.details.configure(state="disabled")
    def mode_changed(self):
        mode=self.mode.get()
        self.source_label.configure(text="Manifest" if mode=="verify" else "Source")
        self.start.configure(text="Create manifest" if mode=="manifest" else "Verify transfer")
        if mode=="manifest":self.destrow.pack_forget()
        else:self.destrow.pack(fill="x",pady=4)
    def pick_source(self):
        path=filedialog.askopenfilename(filetypes=[("JSON manifest","*.json")]) if self.mode.get()=="verify" else filedialog.askdirectory()
        if path:self.source.set(path)
    def pick_destination(self):
        path=filedialog.askdirectory()
        if path:self.destination.set(path)
    def run(self):
        mode=self.mode.get()
        try:
            if not self.source.get() or (mode!="manifest" and not self.destination.get()):raise ValueError("Choose required input folders/manifest")
            source=Path(self.source.get());dest=Path(self.destination.get())
            output=None
            if mode=="manifest":
                selected=filedialog.asksaveasfilename(defaultextension=".manifest.json",filetypes=[("JSON manifest","*.json")])
                if not selected:return
                output=Path(selected)
                if output.exists():raise ValueError("Manifest path already exists")
        except ValueError as exc:
            messagebox.showwarning("CopyProof",str(exc));return
        self.event=threading.Event();event=self.event
        self.report=None;self.latest=None
        self.tree.delete(*self.tree.get_children());self.export.configure(state="disabled");self.start.configure(state="disabled");self.stop.configure(state="normal")
        self.progress.start(12);self.summary.set("HASHING IN PROGRESS")
        self.detail("Reading files in bounded chunks. No source or destination files will be overwritten.")
        def pulse(name,count,nbytes):
            self.latest=(name,count,nbytes)
        def worker():
            try:
                if mode=="manifest":
                    manifest=inventory(source,event,pulse)
                    if event.is_set():raise Cancelled("Verification cancelled")
                    save_new(manifest,output)
                    self.results.put(("manifest",manifest))
                else:
                    report=compare_folders(source,dest,event,pulse) if mode=="compare" else compare(load_manifest(source),inventory(dest,event,pulse))
                    self.results.put(("report",report))
            except Exception as exc:self.results.put(("error",str(exc)))
        threading.Thread(target=worker,daemon=True).start();self.root.after(120,self.poll)
    def poll(self):
        if self.latest:
            name,count,nbytes=self.latest;self.status.set(f"{count:,} entries  •  {nbytes/1024**2:.1f} MiB hashed  •  {name[:90]}")
        try:kind,data=self.results.get_nowait()
        except queue.Empty:self.root.after(120,self.poll);return
        self.event=None;self.progress.stop();self.start.configure(state="normal");self.stop.configure(state="disabled")
        if kind=="error":self.summary.set("VERIFICATION NOT COMPLETE");self.detail(data);self.status.set(data);return
        if kind=="manifest":
            self.summary.set(f"MANIFEST SAVED  |  {len(data['entries'])} ENTRIES  |  {'COMPLETE' if data['complete'] else 'PARTIAL'}")
            self.detail("Portable manifest saved. Keep it trusted and use Verify manifest on the destination.\n"+("\n".join(f"{r['code']}: {r['path']}" for r in data["issues"])))
            self.status.set("Manifest saved locally");return
        self.report=data
        for i,row in enumerate(data["differences"]):self.tree.insert("","end",iid=str(i),values=(row["kind"].upper(),row["path"]),tags=("risk",))
        for side in ("source","destination"):
            for i,row in enumerate(data[side+"_issues"]):self.tree.insert("","end",iid=f"{side}:{i}",values=(side.upper()+" "+row["code"],row["path"]),tags=("warning",))
        self.summary.set(f"{data['result'].upper()}  |  {data['matched_files']} FILES MATCH  |  {len(data['differences'])} DIFFERENCES  |  {data['verified_bytes']/1024**2:.1f} MiB VERIFIED")
        self.detail(render(data));self.export.configure(state="normal");self.status.set("Verification finished • Review findings before trusting the copy")
    def select(self,_=None):
        sel=self.tree.selection()
        if not sel or not self.report:return
        index=sel[0]
        if ":" in index:
            side,n=index.split(":");row=self.report[side+"_issues"][int(n)]
            self.detail(f"{side}: {row['code']}\n{row['path']}\n\n{row['message']}");return
        row=self.report["differences"][int(index)];a,b=row["source"] or {},row["destination"] or {}
        self.detail(f"{row['kind'].upper()}\n{row['path']}\n\nSource: {a}\nDestination: {b}")
    def cancel(self):
        if self.event is not None:self.event.set();self.stop.configure(state="disabled");self.status.set("Cancelling…")
    def close(self):
        if self.event is not None:self.cancel()
        self.root.destroy()
    def save(self):
        if self.report is None:return
        path=filedialog.asksaveasfilename(defaultextension=".report.json",filetypes=[("JSON report","*.json")])
        if path:
            try:save_new(self.report,Path(path));self.status.set("Report saved locally")
            except Exception as exc:messagebox.showerror("CopyProof",str(exc))
def main():
    root=tk.Tk();Window(root);root.mainloop()
if __name__=="__main__":main()
