package mn.eidmongolia.eid;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.net.SocketException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.Test;

/**
 * CA HA (two app instances since 2026-12-03): a cut long-poll / HTTP 5xx is polled again with backoff inside the
 * deadline; 4xx, an interrupt and the deadline end it with the error (Go session_retry_test.go).
 */
public class SessionRetryTest {
    private static final String COMPLETE_OK = "{\"state\":\"COMPLETE\",\"result\":{\"endResult\":\"OK\"}}";

    /**
     * A fake RP-API answering session polls with {@code steps} in order (the last repeats): "CUT" = connection reset, else
     * "status body". The sleeper records each backoff and moves the fake clock by it.
     */
    private static final class Seq {
        final FakeRp rp;
        final String[] steps;
        final List<Duration> sleeps = new ArrayList<>();
        int polls;

        Seq(String... steps) {
            this.steps = steps;
            this.rp = new FakeRp(r -> {
                String s = current();
                int sp = s.indexOf(' ');
                return FakeRp.json(Integer.parseInt(s.substring(0, sp)), s.substring(sp + 1));
            });
        }

        String current() {
            return steps[Math.min(polls - 1, steps.length - 1)];
        }

        EidClient client() {
            return rp.builder()
                .transport(r -> {
                    polls++;
                    if ("CUT".equals(current())) throw new SocketException("Connection reset");
                    return rp.send(r);
                })
                .sleeper(d -> {
                    sleeps.add(d);
                    rp.clock.advance(d);
                })
                .build();
        }
    }

    private static Seq seq(String... steps) {
        return new Seq(steps);
    }

    private static WaitOptions opts(Duration maxWait) {
        return WaitOptions.builder().maxWait(maxWait).serverPoll(Duration.ofSeconds(1)).build();
    }

    @Test
    public void retriesCutConnection() {
        Seq q = seq("CUT", "200 " + COMPLETE_OK);
        SessionResult r = q.client().session().waitForResult("s1", opts(Duration.ofSeconds(20)));
        assertEquals(SessionResult.STATE_COMPLETE, r.state());
        assertEquals(2, q.polls);
        assertEquals(1, q.sleeps.size());
    }

    @Test
    public void retries5xx() {
        Seq q = seq("503 {\"error\":\"unavailable\"}", "502 ", "200 " + COMPLETE_OK);
        SessionResult r = q.client().session().waitForResult("s1", opts(Duration.ofSeconds(20)));
        assertEquals(SessionResult.STATE_COMPLETE, r.state());
        assertEquals(3, q.polls);
        assertEquals(2, q.sleeps.size());
    }

    @Test
    public void doesNotRetry4xx() {
        for (int status : new int[] {404, 400, 401, 403}) {
            Seq q = seq(status + " {\"error\":\"x\"}", "200 " + COMPLETE_OK);
            try {
                q.client().session().waitForResult("s1", opts(Duration.ofSeconds(20)));
                fail("no error for " + status);
            } catch (EidException e) {
                assertEquals(status, e.status());
            }
            assertEquals("polls for " + status, 1, q.polls);
            assertTrue(q.sleeps.isEmpty());
        }
    }

    @Test
    public void deadlineReachedThrowsLastError() {
        Seq q = seq("503 {}");
        Instant start = q.rp.clock.instant();
        try {
            q.client().session().waitForResult("s1", opts(Duration.ofSeconds(5)));
            fail("no error");
        } catch (EidException e) {
            assertEquals(503, e.status());
        }
        assertTrue("retried", q.polls >= 2);
        assertTrue("never beyond the deadline", q.rp.clock.instant().isBefore(start.plusSeconds(5)));
    }

    @Test
    public void interruptEndsTheWait() {
        Seq q = seq("503 {}");
        EidClient c = q.rp.builder()
            .transport(r -> {
                q.polls++;
                return q.rp.send(r);
            })
            .sleeper(d -> {
                throw new InterruptedException();
            })
            .build();
        try {
            c.session().waitForResult("s1", opts(Duration.ofSeconds(20)));
            fail("no error");
        } catch (EidException.Network e) {
            assertTrue(e.cancelled());
            assertTrue(Thread.interrupted()); // clears the flag for the next test
        }
    }

    @Test
    public void backoffIsBoundedWithJitter() {
        long[][] cases = {{1, 500}, {2, 1000}, {3, 2000}, {4, 4000}, {5, 5000}, {60, 5000}};
        for (long[] c : cases) {
            for (int i = 0; i < 50; i++) {
                Duration w = SessionService.pollBackoff((int) c[0]);
                assertFalse(c[0] + ": " + w, w.compareTo(Duration.ofMillis(c[1] / 2)) < 0 || w.compareTo(Duration.ofMillis(c[1])) > 0);
            }
        }
    }
}
