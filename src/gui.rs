use eframe::egui;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::{Duration, Instant},
};
pub fn run() -> eframe::Result {
    eframe::run_native(
        "CopyProof",
        eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default().with_inner_size([1040., 740.]),
            ..Default::default()
        },
        Box::new(|_| Ok(Box::new(App::default()))),
    )
}
enum ResultData {
    Manifest(copyproof::Manifest),
    Report(copyproof::Report),
}
enum Event {
    Progress(String),
    Done(Result<ResultData, String>),
}
struct App {
    mode: u8,
    source: String,
    dest: String,
    output: String,
    status: String,
    result: Option<ResultData>,
    worker: Option<mpsc::Receiver<Event>>,
    cancel: Arc<AtomicBool>,
}
impl Default for App {
    fn default() -> Self {
        Self {
            mode: 0,
            source: String::new(),
            dest: String::new(),
            output: String::new(),
            status: "Ready".into(),
            result: None,
            worker: None,
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }
}
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        let mut done = None;
        if let Some(rx) = &self.worker {
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    Event::Progress(s) => self.status = s,
                    Event::Done(r) => done = Some(r),
                }
            }
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        if let Some(r) = done {
            self.worker = None;
            match r {
                Ok(d) => {
                    self.status = match &d {
                        ResultData::Manifest(m) => format!(
                            "{} entries • {}",
                            m.entries.len(),
                            if m.complete { "complete" } else { "partial" }
                        ),
                        ResultData::Report(r) => format!(
                            "{} • {} matched files • {} differences",
                            r.result,
                            r.matched_files,
                            r.differences.len()
                        ),
                    };
                    self.result = Some(d)
                }
                Err(e) => self.status = e,
            }
        }
        egui::CentralPanel::default().show(ctx,|ui|{
   ui.heading("CopyProof");ui.label("LOCAL FOLDER INTEGRITY  /  SHA-256  /  PORTABLE MANIFEST");ui.separator();
   ui.add_enabled_ui(self.worker.is_none(),|ui|{
    ui.horizontal(|ui|{ui.radio_value(&mut self.mode,0,"Compare folders");ui.radio_value(&mut self.mode,1,"Create manifest");ui.radio_value(&mut self.mode,2,"Verify manifest");});
    ui.horizontal(|ui|{ui.label(if self.mode==2{"Source manifest path"}else{"Source folder path"});ui.add(egui::TextEdit::singleline(&mut self.source).desired_width(570.))});
    if self.mode!=1{ui.horizontal(|ui|{ui.label("Destination folder");ui.add(egui::TextEdit::singleline(&mut self.dest).desired_width(560.))});}
    if ui.button("Scan / verify").clicked(){
     self.result=None;self.status="Scanning…".into();let(tx,rx)=mpsc::channel();self.worker=Some(rx);self.cancel=Arc::new(AtomicBool::new(false));let c=self.cancel.clone();
     let(mode,a,b)=(self.mode,PathBuf::from(&self.source),PathBuf::from(&self.dest));
     thread::spawn(move||{
      let mut last=Instant::now()-Duration::from_secs(1);let mut progress=|side:&str,n:usize,bytes:u64|{if last.elapsed()>=Duration::from_millis(100){last=Instant::now();let _=tx.send(Event::Progress(format!("{side}: {n} entries, {bytes} bytes")));}};
      let r=match mode{
       0=>copyproof::compare_folders(&a,&b,&c,&mut progress).map(ResultData::Report),
       1=>copyproof::inventory(&a,&c,|n,bytes|progress("Source",n,bytes)).map(ResultData::Manifest),
       _=>copyproof::load_manifest(&a).and_then(|m|copyproof::inventory(&b,&c,|n,bytes|progress("Destination",n,bytes)).and_then(|d|copyproof::compare(m,d))).map(ResultData::Report)
      };let _=tx.send(Event::Done(r));
     });
    }
   });
   ui.horizontal(|ui|{if ui.add_enabled(self.worker.is_some(),egui::Button::new("Cancel")).clicked(){self.cancel.store(true,Ordering::Relaxed);self.status="Cancelling…".into();}ui.label(&self.status);});
   ui.horizontal(|ui|{ui.label("New output JSON");ui.text_edit_singleline(&mut self.output);if ui.add_enabled(self.result.is_some()&&!self.output.is_empty(),egui::Button::new("Save new")).clicked(){let p=PathBuf::from(&self.output);let r=match self.result.as_ref().unwrap(){ResultData::Manifest(m)=>copyproof::save(m,&p),ResultData::Report(r)=>copyproof::save(r,&p)};self.status=r.map(|_|"Saved new JSON".into()).unwrap_or_else(|e|e);}});
   ui.separator();
   if let Some(d)=&self.result{match d{
    ResultData::Manifest(m)=>{ui.label(format!("{} entries | {} issues",m.entries.len(),m.issues.len()));egui::ScrollArea::both().show_rows(ui,22.,m.entries.len(),|ui,range|{for i in range{let e=&m.entries[i];ui.horizontal(|ui|{ui.monospace(&e.status);ui.label(&e.kind);ui.label(&e.path);});}});},
    ResultData::Report(r)=>{ui.label(format!("{} matched files • {} directories • {} bytes",r.matched_files,r.matched_directories,r.verified_bytes));egui::ScrollArea::both().show_rows(ui,22.,r.differences.len()+r.source_issues.len()+r.destination_issues.len(),|ui,range|{for i in range{if let Some(d)=r.differences.get(i){ui.horizontal(|ui|{ui.monospace(&d.kind);ui.label(&d.path);});}else if let Some(d)=r.source_issues.iter().chain(&r.destination_issues).nth(i-r.differences.len()){ui.horizontal(|ui|{ui.monospace(&d.code);ui.label(&d.path);ui.label(&d.message);});}}});}
   }}
   ui.separator();ui.label("Read-only verification; relative names may be sensitive. Hash matching does not prove authenticity or future integrity.");
  });
    }
}
