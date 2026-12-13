"""Apply iWAN changes to pristine SFA 7dbe9f8 under GPL-3.0-or-later."""
from pathlib import Path
import shutil

def change(file, before, after):
    file=Path(file)
    text=file.read_text()
    assert text.count(before)==1,(file,before)
    file.write_text(text.replace(before,after))

change('app/build.gradle','applicationId "io.nekohasekai.sfa"','applicationId "io.github.zhongyizhu11.bnk"')
change('app/build.gradle','versionName getVersionProps("VERSION_NAME")','versionName "0.4.0-beta.6"')
change('app/build.gradle','            signingConfig signingConfigs.release\n            vcsInfo','            vcsInfo')
change('app/build.gradle','include "armeabi-v7a", "arm64-v8a", "x86", "x86_64"','include "arm64-v8a"')
change('app/build.gradle','universalApk true','universalApk false')
change('app/src/main/AndroidManifest.xml','android:allowBackup="true"','android:allowBackup="false"')
res=Path('app/src/main/res')
change(res/'values/strings.xml','>sing-box</string>','>iWAN Mobile</string>')
change(res/'layout/activity_add_profile.xml','android:hint="@string/profile_url">','android:hint="网关 SS 链接或 HTTPS 订阅" app:passwordToggleEnabled="true">')
file=Path('app/src/main/java/io/nekohasekai/sfa/ui/profile/NewProfileActivity.kt')
shutil.copy(Path(__file__).with_name('Gateway.kt'),file.parent)
change(file,'        setTitle(R.string.title_new_profile)','''        setTitle(R.string.title_new_profile)
        window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        binding.remoteURL.editText?.inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
        if (!intent.hasExtra("importURL")) {
            binding.name.editText?.setText("iWAN 网关")
            binding.type.text = TypedProfile.Type.Remote.getString(this)
            binding.localFields.isVisible = false
            binding.remoteFields.isVisible = true
            binding.autoUpdateInterval.text = "60"
        }''')
change(file,'                val remoteURL = binding.remoteURL.text','''                val remoteURL = binding.remoteURL.text.trim()
                if (remoteURL.startsWith("ss://")) {
                    val content = runCatching { gatewayProfile(remoteURL) }
                        .getOrElse { error("请使用网关导出的单条 SS 链接") }
                    Libbox.checkConfig(content)
                    typedProfile.type = TypedProfile.Type.Local
                    configFile.writeText(content)
                } else {
                require(remoteURL.startsWith("https://")) { "远程订阅需要 HTTPS" }''')
change(file,'        ProfileManager.create(profile)','        }\n        ProfileManager.create(profile)')
