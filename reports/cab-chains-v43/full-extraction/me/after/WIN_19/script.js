var audiomute=0;
var ipause=0;
var focused="none";
var currentaudio="audio/audio1.htm";

function fadeout(obj) 
{
    obj.style.filter="blendTrans(duration=2)";
	// make sure filter is not already playing
	if ((obj.visibility != "hidden") && (obj.filters.blendTrans.status != 2)) {
        obj.filters.blendTrans.Apply();
        obj.style.visibility="hidden";
	    obj.filters.blendTrans.Play();
	}
}


function fadein(obj) 
{
    obj.style.filter="blendTrans(duration=2)";
	// make sure filter is not already playing
	if ((obj.visibility != "visible") && (obj.filters.blendTrans.status != 2)) {
      obj.filters.blendTrans.Apply();
      obj.style.visibility="visible";
	  obj.filters.blendTrans.Play();
	}
}


function swapsrc(obj,newsrc) 
{
	obj.src=obj.newsrc;
}

function hide(obj)
{
	if (obj.style.visibility!="hidden")
	{
	obj.style.visibility="hidden";
	}
}

function show(obj)
{
	if (obj.style.visibility!="visible")
	{
	obj.style.visibility="visible";
	}
}

function stopaudio()
{
	audiotrack.document.location="audio/silence.htm";
	hide(audio01);
	show(noaudio01);
	audiomute=1;
	noaudio01.focus();
}

function playaudio()
{
	audiomute=0;
	audiotrack.document.location=currentaudio;
	show(audio01);
	hide(noaudio01);
	audio01.focus();
}

function audiotrack1()
{
	currentaudio="audio/audio1.htm";
	if (audiomute!=1)
	{
	audiotrack.document.location=currentaudio;
	}
}

function audiotrack2()
{
	currentaudio="audio/audio2.htm";
	if (audiomute!=1)
	{
	audiotrack.document.location=currentaudio;
	}
}

function audiotrack3()
{
	currentaudio="audio/audio3.htm";
	if (audiomute!=1)
	{
	audiotrack.document.location=currentaudio;
	}
}

function audiotrack4()
{
	currentaudio="audio/audio1.htm";
	if (audiomute!=1)
	{
	audiotrack.document.location=currentaudio;
	}
}

function audiotrack5()
{
	currentaudio="audio/audio2.htm";
	if (audiomute!=1)
	{
	audiotrack.document.location=currentaudio;
	}
}

function audiotrack6()
{
	currentaudio="audio/audio3.htm";
	if (audiomute!=1)
	{
	audiotrack.document.location=currentaudio;
	}
}

function showmeaudio()
{
	if (audiomute!=1)
	{
	audiotrack.document.location="audio/audio4.htm";
	}
}

function showshowme()
{
	fadein(showme01);
	showmeaudio(); 
	tourpause();
}

function showmehide()
{
	MM_changeProp('smimg','','src','showme/clr.gif','IMG');
	hide(showme01);
	tourplay();
	if (audiomute!=1)
	{
	audiotrack.document.location=currentaudio;
	}
}

function tourpause()
{
	if (ipause!=1)
	{
	show(play01);
	hide(pause01);
	ipause=1
	MM_timelineStop();
	play01.focus();
	}
}

function tourplay()
{
	show(pause01);
	hide(play01);
	ipause=0;
	MM_timelinePlay(timeline);
	pause01.focus();
}

function hideall()
{
	hide(scene01);
	hide(scene02);
	hide(scene03);
	hide(scene04);
	hide(scene05);
	hide(scene06);
}

function showmovie()
{
	window.document.MediaPlayer.controls.Play();
	//window.document.MediaPlayer.uiMode = 5;
	audiotrack.document.location="audio/silence.htm";
	tourpause();
	fadein(movie01);
}

function hidemovie()
{
	document.MediaPlayer.URL = "showme/sample.asf";
	hide(movie01);
	tourplay();
	if (audiomute!=1)
	{
	audiotrack.document.location=currentaudio;
	}
}
	
function gotores(loc)
{
	window.open(loc, "addres");
}

function keypressed()
{
if (focused!="none")
{
	if (focused=="exit")
	{
	window.top.close();
	}
	if (focused=="audio01")
	{
	stopaudio();
	}
	if (focused=="pause01")
	{
	tourpause();
	}
	if (focused=="noaudio01")
	{
	playaudio();
	}
	if (focused=="play01")
	{
	tourplay();
	}
	if (focused=="closeshowme01")
	{
	showmehide();
	}
	if (focused=="closemovie01")
	{
	hidemovie();
	}
}
}
