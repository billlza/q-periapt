// SPDX-License-Identifier: Apache-2.0 OR MIT
package dev.qperiapt.android;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

/** Host JVM consumer using the public Java API. Does not log keys or secrets. */
public final class PeerCycles {
    private static final int[] SIZES = {1, 2, 3, 4, 6, 8, 9, 10, 11, 12, 16, 32};
    private final byte[] policy;
    private final byte[] signature;
    private final byte[] root;
    private final QPeriaptSDK.Key[] keys = new QPeriaptSDK.Key[2];
    private final QPeriaptSDK.PublicKey[] peers = new QPeriaptSDK.PublicKey[2];
    private final byte[] ctx = new byte[32];

    private PeerCycles(Path fixture) throws java.io.IOException {
        policy = Files.readAllBytes(fixture.resolve("policy"));
        signature = Files.readAllBytes(fixture.resolve("signature"));
        root = Files.readAllBytes(fixture.resolve("verification_key"));
    }

    private QPeriaptSDK.Runtime runtime() {
        return QPeriaptSDK.Runtime.fromSignedPolicy(policy, signature, root, new byte[0], 4, 4);
    }

    private static void check(boolean ok, String detail) {
        if (!ok) throw new AssertionError(detail);
    }

    private void receive(int which, QPeriaptSDK.Encapsulation e, byte[] context) {
        try (QPeriaptSDK.Secret opened = keys[which].decapsulate(e.ciphertext(), context)) {
            byte[] left = e.secret().exportForProtocol(), right = null;
            try {
                right = opened.exportForProtocol();
                check(left.length == 32 && Arrays.equals(left, right), "recipient agreement");
            } finally {
                QPeriaptAndroid.wipe(left);
                if (right != null) QPeriaptAndroid.wipe(right);
            }
        }
    }

    private void cycle(QPeriaptSDK.Runtime sender, int which, int n) {
        for (int i = 0; i < n; ++i) {
            try (QPeriaptSDK.Encapsulation e = sender.encapsulate(peers[which], ctx)) {
                receive(which, e, ctx);
            }
        }
    }

    private static void closed(Runnable operation) {
        try {
            operation.run();
            throw new AssertionError("expected close");
        } catch (QPeriaptAndroid.QPeriaptException ex) {
            check(ex.code() == -9, "wrong close status");
        }
    }

    private void smoke(QPeriaptSDK.Runtime sender) {
        byte[] last = null;
        for (int k = 0; k < 12; ++k) {
            int which = (k / 3) % 2;
            byte[] copy = peers[which].encoded();
            QPeriaptSDK.PublicKey peer = new QPeriaptSDK.PublicKey(copy);
            Arrays.fill(copy, (byte) 0);
            for (int length : new int[]{0, 32, 64, 65, 65536}) {
                byte[] context = new byte[length];
                if (length > 0) context[0] = (byte) (k + length);
                try (QPeriaptSDK.Encapsulation e = sender.encapsulate(peer, context)) {
                    byte[] ct = e.ciphertext().encoded();
                    check(!Arrays.equals(last, ct), "repeated ciphertext");
                    last = ct;
                    receive(which, e, context);
                }
            }
        }
        QPeriaptSDK.Runtime old = runtime();
        try (QPeriaptSDK.Encapsulation e = old.encapsulate(peers[0], ctx)) {
            old.close();
            closed(() -> e.secret().exportForProtocol());
            closed(() -> old.encapsulate(peers[0], ctx));
        } finally {
            old.close();
        }
        cycle(sender, 1, 4);
        System.out.println("JVM_PEER_PASS");
    }

    private void run(String direction) {
        try (QPeriaptSDK.Runtime sender = runtime();
             QPeriaptSDK.Runtime receiver = runtime();
             QPeriaptSDK.Key a = receiver.generateKey();
             QPeriaptSDK.Key b = receiver.generateKey()) {
            keys[0] = a;
            keys[1] = b;
            peers[0] = a.publicKey();
            peers[1] = b.publicKey();
            check(!Arrays.equals(peers[0].encoded(), peers[1].encoded()), "distinct keys");
            if ("check".equals(direction)) {
                smoke(sender);
                return;
            }
            boolean reverse = "reverse".equals(direction);
            check(reverse || "forward".equals(direction), "direction");
            int count = SIZES.length;
            long[] elapsed = new long[count + 1];
            int[] repeats = new int[count + 1];
            for (int j = 0; j < 128; ++j) cycle(sender, j % 2, 2);
            for (int i = 0; i <= count; ++i) {
                int k = reverse ? count - i : i;
                boolean hit = k == count;
                int n = hit ? 1 : SIZES[k];
                repeats[k] = hit ? 256 : (128 + n - 1) / n;
                cycle(sender, 1, n);
                long start = System.nanoTime();
                for (int rep = 0; rep < repeats[k]; ++rep) cycle(sender, hit ? 1 : rep % 2, n);
                elapsed[k] = System.nanoTime() - start;
            }
            for (int k = 0; k <= count; ++k) {
                String label = k == count ? "steady,1" : "rotate," + SIZES[k];
                System.out.println(label + "," + repeats[k] + "," + elapsed[k]);
            }
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 2) throw new IllegalArgumentException("expected fixture path and direction");
        new PeerCycles(Path.of(args[0])).run(args[1]);
    }
}
