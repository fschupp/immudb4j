/*
Copyright 2026 processQ. All rights reserved.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/
package io.codenotary.immudb4j;

import com.google.protobuf.ByteString;
import com.google.protobuf.Empty;
import io.codenotary.immudb.ImmuServiceGrpc;
import io.codenotary.immudb.ImmudbProto;
import io.codenotary.immudb4j.crypto.HTree;
import io.codenotary.immudb4j.exceptions.VerificationException;
import io.grpc.Server;
import io.grpc.netty.NettyServerBuilder;
import io.grpc.stub.StreamObserver;
import org.testng.Assert;
import org.testng.annotations.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.UnaryOperator;

/**
 * Tampered {@code VerifiableTx} replies must not pass {@link ImmuClient#verifiedTxById(long)}
 * (hardening after immudb v1.12.3, GHSA-jv28-6p2q-mqr9).
 * <p>
 * Runs without an immudb server: the unit tests call the binding check directly, the end-to-end
 * tests run the client against a fake gRPC server that serves an honest or a tampered reply.
 */
public class VerifiedTxByIdTamperingTest {

    private static final long TX_ID = 5;
    private static final int TX_VERSION = 1;

    // ---------- fixtures ----------

    private static byte[] sha256(String s) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
    }

    private static ImmudbProto.TxEntry entry(String key, String value) throws Exception {
        // Schluessel mit Praefix 0 wie bei einfachen KV-Eintraegen.
        byte[] k = ("\0" + key).getBytes(StandardCharsets.UTF_8);
        return ImmudbProto.TxEntry.newBuilder()
                .setKey(ByteString.copyFrom(k))
                .setHValue(ByteString.copyFrom(sha256(value)))
                .setVLen(value.length())
                .build();
    }

    /** Computes the entries hash the way the server does. */
    private static byte[] entriesHash(List<ImmudbProto.TxEntry> entries, int version) throws Exception {
        byte[][] digests = new byte[entries.size()][];
        for (int i = 0; i < entries.size(); i++) {
            digests[i] = TxEntry.valueOf(entries.get(i)).digestFor(version);
        }
        HTree tree = new HTree(entries.size());
        tree.buildWith(digests);
        return tree.root();
    }

    /** An honest transaction whose header is consistent with its entries. */
    private static ImmudbProto.Tx honestTx() throws Exception {
        List<ImmudbProto.TxEntry> entries = Arrays.asList(entry("real-key", "real-value"), entry("other", "x"));
        return withEntries(ImmudbProto.Tx.newBuilder()
                .setHeader(ImmudbProto.TxHeader.newBuilder()
                        .setVersion(TX_VERSION)
                        .setId(TX_ID)
                        .setPrevAlh(ByteString.copyFrom(sha256("prev-alh")))
                        .setTs(1765000000L)
                        .setBlTxId(4)
                        .setBlRoot(ByteString.copyFrom(sha256("bl-root"))))
                .build(), entries, true);
    }

    /** Replaces the entries; with {@code consistentHeader} Nentries and Eh follow the new entries. */
    private static ImmudbProto.Tx withEntries(ImmudbProto.Tx tx, List<ImmudbProto.TxEntry> entries,
                                              boolean consistentHeader) throws Exception {
        ImmudbProto.Tx.Builder b = tx.toBuilder().clearEntries().addAllEntries(entries);
        if (consistentHeader) {
            b.setHeader(tx.getHeader().toBuilder()
                    .setNentries(entries.size())
                    .setEH(ByteString.copyFrom(entriesHash(entries, tx.getHeader().getVersion()))));
        }
        return b.build();
    }

    private static ImmudbProto.VerifiableTx reply(ImmudbProto.Tx tx) {
        return ImmudbProto.VerifiableTx.newBuilder().setTx(tx).build();
    }

    private static TxHeader proven(ImmudbProto.Tx honest) {
        return TxHeader.valueOf(honest.getHeader());
    }

    private static void assertRejected(ImmudbProto.VerifiableTx vtx, TxHeader provenHeader) {
        try {
            ImmuClient.verifyTxAgainstProvenHeader(vtx, TX_ID, provenHeader);
            Assert.fail("tampered reply was accepted");
        } catch (VerificationException expected) {
            // erwartet
        }
    }

    // ---------- unit tests on the binding check ----------

    @Test(testName = "honest reply passes")
    public void honestReplyPasses() throws Exception {
        ImmudbProto.Tx honest = honestTx();
        Tx tx = ImmuClient.verifyTxAgainstProvenHeader(reply(honest), TX_ID, proven(honest));
        Assert.assertEquals(tx.getHeader().getId(), TX_ID);
        Assert.assertEquals(tx.getEntries().size(), 2);
    }

    @Test(testName = "forged entry key and value hash, header untouched")
    public void forgedEntryWithStaleEh() throws Exception {
        ImmudbProto.Tx honest = honestTx();
        List<ImmudbProto.TxEntry> entries = new ArrayList<>(honest.getEntriesList());
        entries.set(0, entry("fake-key", "forged-value"));
        assertRejected(reply(withEntries(honest, entries, false)), proven(honest));
    }

    @Test(testName = "forged entry with matching header Eh")
    public void forgedEntryWithMatchingEh() throws Exception {
        ImmudbProto.Tx honest = honestTx();
        List<ImmudbProto.TxEntry> entries = new ArrayList<>(honest.getEntriesList());
        entries.set(0, entry("fake-key", "forged-value"));
        assertRejected(reply(withEntries(honest, entries, true)), proven(honest));
    }

    @Test(testName = "injected entry with consistent Nentries and Eh")
    public void injectedEntry() throws Exception {
        ImmudbProto.Tx honest = honestTx();
        List<ImmudbProto.TxEntry> entries = new ArrayList<>(honest.getEntriesList());
        entries.add(entry("injected-key", "forged-value"));
        assertRejected(reply(withEntries(honest, entries, true)), proven(honest));
    }

    @Test(testName = "dropped entry with consistent Nentries and Eh")
    public void droppedEntry() throws Exception {
        ImmudbProto.Tx honest = honestTx();
        List<ImmudbProto.TxEntry> entries = new ArrayList<>(honest.getEntriesList().subList(0, 1));
        assertRejected(reply(withEntries(honest, entries, true)), proven(honest));
    }

    @Test(testName = "forged timestamp")
    public void forgedTimestamp() throws Exception {
        ImmudbProto.Tx honest = honestTx();
        ImmudbProto.Tx forged = honest.toBuilder()
                .setHeader(honest.getHeader().toBuilder().setTs(946684800L))
                .build();
        assertRejected(reply(forged), proven(honest));
    }

    @Test(testName = "forged header, proven header is a different tx")
    public void headerDoesNotMatchProvenHeader() throws Exception {
        ImmudbProto.Tx honest = honestTx();
        ImmudbProto.Tx other = honest.toBuilder()
                .setHeader(honest.getHeader().toBuilder().setPrevAlh(ByteString.copyFrom(sha256("other"))))
                .build();
        assertRejected(reply(honest), proven(other));
    }

    @Test(testName = "wrong tx id, consistent with the proven header")
    public void wrongTxId() throws Exception {
        ImmudbProto.Tx honest = honestTx();
        ImmudbProto.Tx otherId = honest.toBuilder()
                .setHeader(honest.getHeader().toBuilder().setId(TX_ID + 1))
                .build();
        assertRejected(reply(otherId), proven(otherId));
    }

    @Test(testName = "entry count larger than entries does not crash")
    public void entryCountLargerThanEntries() throws Exception {
        ImmudbProto.Tx honest = honestTx();
        ImmudbProto.Tx forged = honest.toBuilder()
                .setHeader(honest.getHeader().toBuilder().setNentries(5))
                .build();
        assertRejected(reply(forged), proven(honest));
    }

    @Test(testName = "entry count larger than an empty entry list does not crash")
    public void entryCountWithoutEntries() throws Exception {
        ImmudbProto.Tx honest = honestTx();
        assertRejected(reply(honest.toBuilder().clearEntries().build()), proven(honest));
    }

    @Test(testName = "entry count smaller than entries")
    public void entryCountSmallerThanEntries() throws Exception {
        ImmudbProto.Tx honest = honestTx();
        ImmudbProto.Tx forged = honest.toBuilder()
                .setHeader(honest.getHeader().toBuilder().setNentries(1))
                .build();
        assertRejected(reply(forged), proven(honest));
    }

    @Test(testName = "missing tx or header")
    public void missingTxOrHeader() throws Exception {
        ImmudbProto.Tx honest = honestTx();
        assertRejected(ImmudbProto.VerifiableTx.getDefaultInstance(), proven(honest));
        assertRejected(reply(honest.toBuilder().clearHeader().build()), proven(honest));
        assertRejected(reply(honest), null);
    }

    @Test(testName = "unsupported header version is a VerificationException, not a RuntimeException")
    public void unsupportedVersion() throws Exception {
        ImmudbProto.Tx honest = honestTx();
        ImmudbProto.Tx forged = honest.toBuilder()
                .setHeader(honest.getHeader().toBuilder().setVersion(7))
                .build();
        assertRejected(reply(forged), proven(forged));
    }

    // ---------- end-to-end through verifiedTxById ----------

    /**
     * Fake immudb server: a fresh client (local state at tx 0) proves against the target header of
     * the dual proof, which carries the honest header. The served tx can be tampered with.
     */
    private static final class FakeImmuService extends ImmuServiceGrpc.ImmuServiceImplBase {
        private final ImmudbProto.VerifiableTx reply;

        FakeImmuService(ImmudbProto.VerifiableTx reply) {
            this.reply = reply;
        }

        @Override
        public void openSession(ImmudbProto.OpenSessionRequest request,
                                StreamObserver<ImmudbProto.OpenSessionResponse> obs) {
            obs.onNext(ImmudbProto.OpenSessionResponse.newBuilder().setSessionID("fake-session").build());
            obs.onCompleted();
        }

        @Override
        public void closeSession(Empty request, StreamObserver<Empty> obs) {
            obs.onNext(Empty.getDefaultInstance());
            obs.onCompleted();
        }

        @Override
        public void keepAlive(Empty request, StreamObserver<Empty> obs) {
            obs.onNext(Empty.getDefaultInstance());
            obs.onCompleted();
        }

        @Override
        public void currentState(Empty request, StreamObserver<ImmudbProto.ImmutableState> obs) {
            obs.onNext(ImmudbProto.ImmutableState.newBuilder()
                    .setDb("defaultdb")
                    .setTxId(0)
                    .setTxHash(ByteString.copyFrom(new byte[Consts.SHA256_SIZE]))
                    .build());
            obs.onCompleted();
        }

        @Override
        public void verifiableTxById(ImmudbProto.VerifiableTxRequest request,
                                     StreamObserver<ImmudbProto.VerifiableTx> obs) {
            obs.onNext(reply);
            obs.onCompleted();
        }
    }

    private static Tx runAgainstFakeServer(UnaryOperator<ImmudbProto.Tx> tamper) throws Exception {
        ImmudbProto.Tx honest = honestTx();
        ImmudbProto.VerifiableTx vtx = ImmudbProto.VerifiableTx.newBuilder()
                .setTx(tamper.apply(honest))
                .setDualProof(ImmudbProto.DualProof.newBuilder()
                        .setSourceTxHeader(honest.getHeader())
                        .setTargetTxHeader(honest.getHeader()))
                .build();

        Server server = NettyServerBuilder.forPort(0).addService(new FakeImmuService(vtx)).build().start();
        ImmuClient client = ImmuClient.newBuilder()
                .withServerUrl("localhost")
                .withServerPort(server.getPort())
                .withStateHolder(new SerializableImmuStateHolder())
                .build();
        try {
            client.openSession("defaultdb", "immudb", "immudb");
            try {
                return client.verifiedTxById(TX_ID);
            } finally {
                client.closeSession();
            }
        } finally {
            client.shutdown();
            server.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        }
    }

    @Test(testName = "verifiedTxById accepts the honest reply")
    public void endToEndHonest() throws Exception {
        Tx tx = runAgainstFakeServer(UnaryOperator.identity());
        Assert.assertEquals(tx.getHeader().getId(), TX_ID);
    }

    @Test(testName = "verifiedTxById rejects a forged entry with matching Eh")
    public void endToEndForgedEntry() throws Exception {
        try {
            runAgainstFakeServer(tx -> {
                try {
                    List<ImmudbProto.TxEntry> entries = new ArrayList<>(tx.getEntriesList());
                    entries.set(0, entry("fake-key", "forged-value"));
                    return withEntries(tx, entries, true);
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });
            Assert.fail("tampered reply was accepted");
        } catch (VerificationException expected) {
            // erwartet
        }
    }

    @Test(testName = "verifiedTxById rejects an entry count larger than the entries")
    public void endToEndEntryCount() throws Exception {
        try {
            runAgainstFakeServer(tx -> tx.toBuilder()
                    .setHeader(tx.getHeader().toBuilder().setNentries(5))
                    .build());
            Assert.fail("tampered reply was accepted");
        } catch (VerificationException expected) {
            // erwartet
        }
    }
}
