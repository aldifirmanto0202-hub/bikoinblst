// frida_appcheck.js
Java.perform(function () {
    var CallServerInterceptor = Java.use("okhttp3.internal.http.CallServerInterceptor");

    CallServerInterceptor.intercept.implementation = function (chain) {
        var request = chain.request();
        var appcheck = request.header("X-Firebase-AppCheck");
        if (appcheck) {
            console.log("[AppCheck] " + appcheck);
            var f = new File("/storage/emulated/0/Documents/BTCFINAL/sessions/appcheck.txt", "w");
            f.write(appcheck);
            f.flush();
            f.close();
        }
        return this.intercept(chain);
    };
});