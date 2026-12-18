// ICS Connectivity status.
var ICS_CONN_STARTING = 1;
var ICS_CONN_CONNECTING = 2;
var ICS_CONN_CONNECTED = 3;
var ICS_CONN_DISCONNECTING = 4;
var ICS_CONN_DISCONNECTED = 5;
var ICS_CONN_STOPPED = 6;
var ICS_CONN_PERMANENT = 7;
var ICS_CONN_UNK_DIAL_STATE = 8;
var ICS_CONN_CALLWAITING = 9;
var ICS_CONN_HN_UNAVAILABLE = 1000;
var ICS_CONN_TIMEOUT = 5000;

var oldState = ICS_CONN_DISCONNECTED;
var currentState = ICS_CONN_DISCONNECTED;

// Types of connections to the Internet via ICS
var ICS_CONN_TYPE_REG = 0;
var ICS_CONN_TYPE_ISP = 1;
var ICS_CONN_TYPE_REF = 2;
var ICS_CONN_TYPE_MIG = 3;

var ICS_Error_Id = 0;
var ICS_ERR_HN_UNAVAILABLE = ICS_Error_Id++;
var ICS_ERR_MODEM_DISCONNECTED = ICS_Error_Id++;
var ICS_ERR_MODEM_FAILED_CONNECT = ICS_Error_Id++;
var ICS_ERR_STOPPED = ICS_Error_Id++;
var ICS_ERR_PERM_DISCONNECTED = ICS_Error_Id++;
var ICS_ERR_TIMEOUT = ICS_Error_Id++;

var L_ERR_HN_UNAVAILABLE_Text = "Your Home Network Appears to be <b>disconnected</b>. Please make sure that the network cable is securely connected to the computer and the Home Network.<br><br>Click <b>Retry</b> to try connecting again.";
// var L_ERR_MODEM_DISCONNECTED = "The Shared Internet connection was unexpectedly interrupted. If your shared Internet Connection is a modem connection. It might have been disconnected.";
// var L_ERR_MODEM_FAILED_CONNECT = "The Shared Internet connection was unexpectedly interrupted as it was being established.<br><br>Click <b>Retry</b> to try connecting again.";
var L_ERRSTOPPED_Text = "Internet Connection Sharing is presently not available on your network. Click <b>Retry</b> to try connecting again.";
var L_ERR_PERM_DISCONNECTED_Text = "Internet Connection Sharing has been disconnected. If you're using a high-speed adapter to connect to the Internet (e.g. Broadband), please ensure that the adapter has been correctly configured and that the cables are securely attached.<br><br>Click <b>Retry</b> to try connecting again.";
var L_ERRTIMEOUT_Text = "There is a problem connecting to the Internet. Either your connection has timed out or this computer is not configured correctly to use the Shared Internet Connection. <br><br>Click <b>Retry</b> to try connecting again.";

<!--REQUIRED FUNCTION NAME-->
function OnIcsConnectionStatus(iStatus)
{
    oldState = currentState;
    currentState = iStatus;

    switch (g_CurrentCKPT)
    {
    case CKPT_REGISTER3 : case CKPT_ISPSIGNUP : case CKPT_REFDIAL : case CKPT_MIGDIAL :
        break;
    default:
        return;
    }

    switch(iStatus)
    {
        case ICS_CONN_TIMEOUT:
                ICS_Error_Id = ICS_ERR_TIMEOUT;
                g.navigate(g_OOBEDir + "icserror\\icsdc.htm");
                break;
        case ICS_CONN_PERMANENT:
                break;
        case ICS_CONN_STOPPED:
                switch (oldState)
                {
                    case ICS_CONN_PERMANENT:
                         ICS_Error_Id = ICS_ERR_STOPPED;
                         g.navigate(g_OOBEDir + "icserror\\icsdc.htm");
                         break;
                    default:
                         break;
                }
                break;
        case ICS_CONN_HN_UNAVAILABLE:
                ICS_Error_Id = ICS_ERR_HN_UNAVAILABLE;
                g.navigate(g_OOBEDir + "icserror\\icsdc.htm");
                break;
        default:
                break;
    }
}



// one page handles all disconnect errors

function IcsDcError_LoadMe()
{
    g.btnNext.disabled = false;
    InitFrameRef();
    InitButtons();
    g.btnNext.onclick = IcsErrorNextBtnHandler;
    g.btnSkip.onclick = IcsErrorSkipBtnHandler;

    switch (ICS_Error_Id)
    {

    case ICS_ERR_HN_UNAVAILABLE:
        g.ErrorPara1.innerHTML = L_ERR_HN_UNAVAILABLE_Text;
        break;
    case ICS_ERR_STOPPED:
        g.ErrorPara1.innerHTML = L_ERRSTOPPED_Text;
        break;
    case ICS_ERR_PERM_DISCONNECTED:
        g.ErrorPara1.innerHTML = L_ERR_PERM_DISCONNECTED_Text;
        break;
    case ICS_ERR_TIMEOUT:
        g.ErrorPara1.innerHTML = L_ERRTIMEOUT_Text;
        break;
    }
    g.btnNext.focus();
}


function IcsErrorNextBtnHandler()
{
    DisableAllButtons();
    switch (g_CurrentCKPT)
    {
    case CKPT_REGISTER3:
        IcsConnect(ICS_CONN_TYPE_REG);
        break;
    case CKPT_ISPSIGNUP:
        IcsConnect(ICS_CONN_TYPE_ISP);
        break;
    case CKPT_REFDIAL:
        IcsConnect(ICS_CONN_TYPE_REF);
        break;
    case CKPT_MIGDIAL:
        IcsConnect(ICS_CONN_TYPE_MIG);
        break;  
    default:
        break;
    }
}

function IcsErrorSkipBtnHandler()
{
       GoCancel();
}

function IcsConnect(iConnectionType)
{
    if ((window.external.IsIcsHostReachable())==false)
    {
         OnIcsConnectionStatus ( ICS_CONN_HN_UNAVAILABLE );
         return;
    }
    switch (iConnectionType)
    {
    case ICS_CONN_TYPE_REG:
        window.external.Connect(CONNECTED_REGISTRATION, "reg.isp");
        if ( window.external.IsIcsAvailable() && StatusObj.get_Status(ICS_FOR_OOBE))
        {
            if (g_PostToMS)
            {
                window.external.PostRegData (POST_TO_MS);
                StatusObj.set_Status(MS_REGISTRATION, true);
            }
            if (g_PostToOEM)
            {
                if (0 == RegisterObj.get_OEMAddRegPage)
                {
                    window.external.PostRegData(POST_TO_OEM);
                    StatusObj.set_Status(OEM_REGISTRATION, true);
                    PopCKPT(CKPT_REGISTER3);
                    PopCKPT(CKPT_REGISTER1);
                    GoNavigate(CKPT_ISPSIGNUP);
                }
                else
                {
                    g.navigate(g_OOBEDir + "html\\oemreg\\oemadd.htm");
                }
            }
            else
            {
                PopCKPT(CKPT_REGISTER3);
                PopCKPT(CKPT_REGISTER1);
                GoNavigate(CKPT_ISPSIGNUP);
            }
            
            if ((g_PostToMS && g_PostToOEM && (1 == RegisterObj.get_PostToOEM)) ||
                ((0 == RegisterObj.get_PostToOEM) && g_PostToMS))
            {
                if (APP_OOBE_MODE == window.external.Directions.get_AppMode())
                {
                    window.external.StopRemind(REMIND_REG);
                }
                else
                {
                    window.external.DeleteRemind(REMIND_REG);
                }
            }
        }
        break;  
    case ICS_CONN_TYPE_ISP:
        window.external.Connect(CONNECTED_ISP_SIGNUP, "msobe.isp");
        break;
    case ICS_CONN_TYPE_REF:
        window.external.Connect(CONNECTED_REFFERAL, "migrate.isp");
        break;
    case ICS_CONN_TYPE_MIG:
        window.external.Connect(CONNECTED_ISP_MIGRATE, gselectedISPIndx);
        break;
    default:
        break;
    }
}