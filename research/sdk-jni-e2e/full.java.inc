private void full() {
    final int n = 768, warmups = 256;
    byte[] context = new byte[32];
    long[][] samples = new long[2][n + 1];
    for (int mode = 0; mode < 2; mode++) {
        for (int i = -warmups - 1; i < n; i++) {
            long start = System.nanoTime();
            if (mode == 0) {
                try (QPeriaptSDK.Runtime r = runtime(1);
                     QPeriaptSDK.Key k = r.generateKey();
                     QPeriaptSDK.Encapsulation e = r.encapsulate(k.publicKey(), context);
                     QPeriaptSDK.Secret s = k.decapsulate(e.ciphertext(), context)) {
                    sameSecret(e.secret(), s, true);
                }
            } else {
                try (QPeriaptSDK.Runtime r = runtime(1);
                     QPeriaptSDK.Runtime sender = runtime(1);
                     QPeriaptSDK.Key k = r.generateKey();
                     QPeriaptSDK.Encapsulation e = sender.encapsulate(k.publicKey(), context);
                     QPeriaptSDK.Secret s = k.decapsulate(e.ciphertext(), context)) {
                    sameSecret(e.secret(), s, true);
                }
            }
            long elapsed = System.nanoTime() - start;
            if (i == -warmups - 1 || i >= 0) {
                samples[mode][i < 0 ? 0 : i + 1] = elapsed;
            }
        }
    }
    System.out.println("mode,index,ns");
    for (int mode = 0; mode < 2; mode++) {
        String name = mode == 0 ? "single_runtime" : "dual_runtime";
        for (int i = -1; i < n; i++) {
            System.out.println(name + "," + i + "," + samples[mode][i + 1]);
        }
    }
}
