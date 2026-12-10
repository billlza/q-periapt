package dev.qperiapt.rtl.companion;
import android.app.Activity;
import android.os.Bundle;
import android.os.Build;
import android.system.Os;
import android.system.OsConstants;
import android.content.Intent;
import android.widget.TextView;
import android.widget.ScrollView;
import android.widget.LinearLayout;
import android.widget.Button;
import android.net.Uri;
import android.provider.Settings;
import android.util.Log;
import android.graphics.Typeface;
import android.util.TypedValue;
import java.io.FileInputStream;
import java.security.MessageDigest;
import java.util.UUID;

public final class Companion extends Activity {
    private final String pkg = "dev.qperiapt.androidsmoke";
    private TextView text;
    private String id, device, status, digest;
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        device = Build.MANUFACTURER + " " + Build.MODEL + "\nAndroid API " + Build.VERSION.SDK_INT +
          "   " + Build.SUPPORTED_ABIS[0] + "\nKernel page size: " + Os.sysconf(OsConstants._SC_PAGESIZE) + " bytes";
        text = new TextView(this); text.setTextSize(TypedValue.COMPLEX_UNIT_SP,18);
        text.setPadding(24,32,24,24); text.setTypeface(Typeface.MONOSPACE); text.setTextIsSelectable(true);
        LinearLayout layout = new LinearLayout(this); layout.setOrientation(LinearLayout.VERTICAL);
        ScrollView scroll = new ScrollView(this); scroll.addView(text);
        layout.addView(scroll, new LinearLayout.LayoutParams(-1,0,1));
        Button detail = new Button(this); detail.setText("Release APK app info");
        detail.setOnClickListener(new android.view.View.OnClickListener(){public void onClick(android.view.View v){startActivity(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,Uri.parse("package:"+pkg)));}});
        Button rerun = new Button(this); rerun.setText("Run installed release again");
        rerun.setOnClickListener(new android.view.View.OnClickListener(){public void onClick(android.view.View v){startActivity(new Intent(Companion.this,Companion.class));finish();}});
        layout.addView(detail); layout.addView(rerun); setContentView(layout);
        if (state!=null && state.getString("id")!=null) {
            id=state.getString("id"); digest=state.getString("digest"); show(state.getString("status")); return;
        }
        id=UUID.randomUUID().toString().replace("-","");
        digest="(unread)";
        try {
            MessageDigest hasher=MessageDigest.getInstance("SHA-256");
            try(FileInputStream in=new FileInputStream(getPackageManager().getApplicationInfo(pkg,0).sourceDir)) {
                byte[] block=new byte[65536]; int n;
                while((n=in.read(block))!=-1) hasher.update(block,0,n);
            }
            StringBuilder hex=new StringBuilder();
            for(byte b:hasher.digest()) hex.append(String.format("%02x",b & 255));
            digest=hex.toString();
            if (!digest.equals("2e0f3dbcbb4faf1c91887ed60053a0e107f68fa36aa6b2b9fb62b7d36a00ed3b") &&
               !digest.equals("35d83afac5ebd9e8ee72ed15f65d32f0da63cb46f6dcf294078954738318b90a"))
                throw new Exception("Installed APK differs from the release export");
            Log.i("QPeriaptRTL","QPERIAPT_RTL_PREP run-id="+id+" sha256="+digest+" model="+Build.MODEL+
                  " api="+Build.VERSION.SDK_INT+" abi="+Build.SUPPORTED_ABIS[0]+
                  " page_size="+Os.sysconf(OsConstants._SC_PAGESIZE));
            show("Calling exported smoke activity...");
            Intent i=new Intent().setClassName(pkg,pkg+".QPeriaptSmokeActivity");
            i.putExtra("qperiapt_run_id",id); startActivityForResult(i,1);
        } catch(Exception failure) {show("Launch error: " + failure);}
    }
    private void show(String message) {
        status=message;
        text.setText("Q-periapt 0.2.1 launcher\n\n"+device+"\n\n"+status+
                "\n\nRun ID\n"+id+"\n\nInstalled release APK SHA-256\n"+digest);
    }
    @Override public void onActivityResult(int request,int code,Intent data) {
        super.onActivityResult(request,code,data);
        if(request==1) show("Activity returned. Check device log QPeriaptSmoke for PASS or FAIL with this run ID.");
    }
    @Override protected void onSaveInstanceState(Bundle b) {
        super.onSaveInstanceState(b); b.putString("id",id); b.putString("digest",digest); b.putString("status",status);
    }
}
