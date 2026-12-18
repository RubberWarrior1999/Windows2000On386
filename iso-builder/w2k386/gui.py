"""Windows2000On386 desktop app. The worker calls the same CLI engine."""
from pathlib import Path
import json,queue,re,sys,threading,tkinter as tk
from tkinter import ttk,filedialog,messagebox
from .automatic import downloads_directory,run_automatic
class Application:
    def __init__(self,root,app,defaults=None):
        self.root=root;self.app=Path(app);defaults=defaults or {}
        self.events=queue.Queue();self.running=False;self.cancel=threading.Event()
        width=min(920,max(360,root.winfo_screenwidth()-80));height=min(600,max(320,root.winfo_screenheight()-120))
        root.title('Windows2000On386 · Creador de ISO');root.geometry(f'{width}x{height}');root.minsize(min(780,width),min(480,height))
        frame=ttk.Frame(root,padding=18);frame.pack(fill='both',expand=True)
        frame.columnconfigure(1,weight=1);frame.rowconfigure(10,weight=1)
        ttk.Label(frame,text='Windows2000On386',font=('Segoe UI',22,'bold')).grid(row=0,column=0,columnspan=3,sticky='w')
        ttk.Label(frame,text='Elige tu ISO original. El parche 386 ya está incluido.').grid(row=1,column=0,columnspan=3,sticky='w',pady=(3,15))
        profile=json.loads((self.app/'profiles/w2k386.json').read_text(encoding='utf8'))
        ttk.Label(frame,text=profile['display_name'],wraplength=850).grid(row=2,column=0,columnspan=3,sticky='w',pady=(0,10))
        self.values={};self.controls=[]
        self.values['source']=tk.StringVar(value=str(defaults.get('source') or ''))
        ttk.Label(frame,text='ISO original').grid(row=3,column=0,sticky='w',pady=5)
        ttk.Label(frame,textvariable=self.values['source'],wraplength=650).grid(row=3,column=1,columnspan=2,sticky='w',padx=10)
        self.destination=tk.StringVar(value=str(defaults.get('destination') or downloads_directory()))
        self.output_info=tk.StringVar(value='La ISO nueva se guardará automáticamente en Descargas / Windows2000On386.')
        ttk.Label(frame,textvariable=self.output_info,wraplength=850).grid(row=4,column=0,columnspan=3,sticky='w',pady=8)
        self.output_path=None
        ttk.Label(frame,text='Arranque normal con animación original y selección normal del controlador de vídeo.',wraplength=850).grid(row=6,column=0,columnspan=3,sticky='w',pady=(12,3))
        ttk.Label(frame,text='Las ISO generadas son experimentales. Crear y verificar el medio no certifica una instalación limpia.',wraplength=850).grid(row=7,column=0,columnspan=3,sticky='w',pady=(0,8))
        self.advanced=ttk.Frame(frame);self.advanced.columnconfigure(1,weight=1)
        self.reserve=tk.StringVar(value=str(defaults.get('reserve_gib',10)))
        self.maximum=tk.StringVar(value=str(defaults.get('max_new_gib',4)))
        ttk.Label(self.advanced,text='Destino (opcional)').grid(row=0,column=0,sticky='w')
        e=ttk.Entry(self.advanced,textvariable=self.destination,state='readonly');e.grid(row=0,column=1,sticky='ew',padx=8)
        self.destination_button=ttk.Button(self.advanced,text='Cambiar…',command=self.choose_destination);self.destination_button.grid(row=0,column=2);self.controls.append(self.destination_button)
        ttk.Label(self.advanced,text='Reserva libre (GiB)').grid(row=1,column=0,sticky='w')
        e=ttk.Entry(self.advanced,textvariable=self.reserve,width=8);e.grid(row=1,column=1,sticky='w',padx=8);self.controls.append(e)
        ttk.Label(self.advanced,text='Límite nuevo por construcción (GiB)').grid(row=2,column=0,sticky='w')
        e=ttk.Entry(self.advanced,textvariable=self.maximum,width=8);e.grid(row=2,column=1,sticky='w',padx=8);self.controls.append(e)
        self.show_advanced=tk.BooleanVar(value=False)
        ttk.Checkbutton(frame,text='Opciones de ejecución',variable=self.show_advanced,command=self.toggle).grid(row=8,column=0,columnspan=3,sticky='w')
        self.progress=ttk.Progressbar(frame,mode='indeterminate');self.progress.grid(row=9,column=0,columnspan=3,sticky='ew',pady=6)
        box=ttk.Frame(frame);box.grid(row=10,column=0,columnspan=3,sticky='nsew');box.rowconfigure(0,weight=1);box.columnconfigure(0,weight=1)
        self.log=tk.Text(box,state='disabled',wrap='word',height=13);self.log.grid(row=0,column=0,sticky='nsew')
        scrollbar=ttk.Scrollbar(box,command=self.log.yview);scrollbar.grid(row=0,column=1,sticky='ns');self.log.configure(yscrollcommand=scrollbar.set)
        self.status=ttk.Label(frame,text='Listo');self.status.grid(row=11,column=0,sticky='w',pady=(12,0))
        buttons=ttk.Frame(frame);buttons.grid(row=11,column=1,columnspan=2,sticky='e',pady=(12,0))
        self.cancel_button=ttk.Button(buttons,text='Cancelar',command=self.stop,state='disabled');self.cancel_button.pack(side='left',padx=6)
        self.build_button=ttk.Button(buttons,text='Elegir ISO original y crear',command=self.choose_and_build);self.build_button.pack(side='left')
        root.protocol('WM_DELETE_WINDOW',self.close);root.after(100,self.pump)
    def toggle(self):
        if self.show_advanced.get():self.advanced.grid(row=12,column=0,columnspan=3,sticky='ew',pady=8)
        else:self.advanced.grid_remove()
    def choose_destination(self):
        path=filedialog.askdirectory(title='Destino opcional de la ISO nueva')
        if path:self.destination.set(path);self.output_info.set('Destino: '+str(Path(path)/'Windows2000On386'))
    def choose_and_build(self):
        if self.running:return
        path=filedialog.askopenfilename(title='Selecciona tu ISO original de Windows 2000',filetypes=[('Imágenes ISO','*.iso')])
        if path:self.values['source'].set(path);self.build()
    def arguments(self):
        values={k:v.get().strip() for k,v in self.values.items()}
        if not values['source']:raise ValueError('Selecciona tu ISO original de Windows 2000.')
        values['destination']=self.destination.get().strip() or None
        values.update(reserve_gib=float(self.reserve.get()),max_new_gib=float(self.maximum.get()))
        if values['reserve_gib']<0 or values['max_new_gib']<=0:raise ValueError('Revisa los límites de espacio.')
        return values
    def build(self):
        if self.running:return
        try:args=self.arguments()
        except (ValueError,OSError) as e:messagebox.showerror('Revisa las entradas',str(e));return
        self.running=True;self.cancel.clear();self.build_button.configure(state='disabled');self.cancel_button.configure(state='normal')
        for widget in self.controls:widget.configure(state='disabled')
        self.status.configure(text='Comprobando y creando…');self.progress.configure(mode='indeterminate');self.progress.start(12)
        threading.Thread(target=self.worker,args=(args,),daemon=False).start()
    def worker(self,args):
        try:
            result=run_automatic(self.app,**args,log=lambda s:self.events.put(('log',s)),cancel=self.cancel,on_paths=lambda paths:self.events.put(('paths',paths)))
            self.events.put(('done',result))
        except Exception as e:self.events.put(('failed',type(e).__name__+': '+str(e)))
    def append(self,s):
        self.log.configure(state='normal');self.log.insert('end',s+'\n');self.log.see('end');self.log.configure(state='disabled')
    def pump(self):
        while True:
            try:kind,value=self.events.get_nowait()
            except queue.Empty:break
            if kind=='paths':
                self.output_info.set('ISO de salida: '+value['output']);continue
            if kind=='log':
                self.append(value);m=re.search(r'\bISO (\d+)%',value)
                if m:self.progress.stop();self.progress.configure(mode='determinate',value=int(m.group(1)))
            else:
                self.running=False;self.progress.stop();self.cancel_button.configure(state='disabled');self.build_button.configure(state='normal')
                for widget in self.controls:widget.configure(state='normal')
                if kind=='done':
                    self.progress.configure(mode='determinate',value=100);self.status.configure(text='ISO creada y verificada')
                    self.output_path=Path(value['output_path']);self.output_info.set('ISO creada: '+str(self.output_path))
                    self.append('SHA-256 '+value['iso']['sha256'])
                else:self.status.configure(text='Se conservó el estado de la construcción');self.append(value)
        self.root.after(100,self.pump)
    def stop(self):
        if self.running:self.cancel.set();self.cancel_button.configure(state='disabled');self.status.configure(text='Cancelando en el siguiente punto seguro…')
    def close(self):
        if self.running:
            if messagebox.askyesno('Construcción en curso','¿Solicitar la cancelación y conservar los archivos parciales?'):self.stop()
            return
        self.root.destroy()
def start(app,defaults=None):
    root=tk.Tk();Application(root,app,defaults);root.mainloop()

