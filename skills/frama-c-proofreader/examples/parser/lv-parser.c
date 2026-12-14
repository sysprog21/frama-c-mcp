/*
 * A parser for untrusted input: a buffer of records, each one a length byte
 * L followed by L payload bytes. L == 0 is malformed, and so is a record that
 * claims more bytes than the buffer has left.
 *
 * lv_next reads one record. lv_scan walks a window of them and reports how
 * many it found and how many payload bytes they hold. Both accept a NULL
 * buffer and their bodies test it, so the contract and the body agree.
 */
#include <stdint.h>

typedef uint8_t u8;
typedef uint32_t u32;

/*@
  requires window: buf == \null || \valid_read(buf + (0 .. len - 1));
  requires out:    \valid(plen) && \valid(eaten);
  requires sep:    \separated(plen, eaten, buf + (0 .. len - 1));

  terminates \true;
  exits      \false;
  assigns    *plen, *eaten;

  ensures sign:     \result == 0 || \result == -1;
  ensures progress: \result == 0 ==> 2 <= *eaten <= len;
  ensures exact:    \result == 0 ==> *plen == buf[0] && *eaten == 1 + buf[0];
  ensures success:  (buf != \null && len >= 1 && 1 <= buf[0] && buf[0] <= len - 1)
                      ==> \result == 0;
  ensures init:     \result == 0 ==> \initialized(plen) && \initialized(eaten);
  ensures empty:    (buf == \null || len == 0) ==> \result == -1;
  ensures zero:     (buf != \null && len >= 1 && buf[0] == 0) ==> \result == -1;
  ensures cut:      (buf != \null && len >= 1 && buf[0] > len - 1) ==> \result == -1;
*/
int lv_next(const u8 *buf, u32 len, u32 *plen, u32 *eaten)
{
    u32 l;

    if (buf == 0 || len == 0)
        return -1;
    l = buf[0];
    if (l == 0)
        return -1;
    if (len - 1 < l) /* len >= 1 is known here, so len - 1 cannot wrap */
        return -1;
    *plen = l;
    *eaten = 1 + l;
    return 0;
}

/*
 * (base, off, len) addressing: the window is base[off .. off + len - 1].
 * An empty window is valid input with zero records, but a NULL base is
 * rejected. `base + off` is formed only after both tests, since it is
 * undefined for a NULL base and says nothing about an empty window.
 */
/*@
  requires bound:  off + len <= UINT32_MAX;
  requires window: base == \null || \valid_read(base + (off .. off + len - 1));
  requires out:    \valid(count) && \valid(payload);
  requires sep:    \separated(count, payload, base + (off .. off + len - 1));

  terminates \true;
  exits      \false;
  assigns    *count, *payload;

  ensures sign:  \result == 0 || \result == -1;
  ensures total: \result == 0 ==> *count + *payload == len;
  ensures empty: (base != \null && len == 0) ==> \result == 0 && *count == 0 && *payload == 0;
  ensures null:  base == \null ==> \result == -1;
  ensures single: (base != \null && len >= 2 && 1 <= base[off] && base[off] + 1 == len)
                    ==> \result == 0 && *count == 1 && *payload == base[off];
*/
int lv_scan(const u8 *base, u32 off, u32 len, u32 *count, u32 *payload)
{
    const u8 *buf;
    u32 remain = len, n = 0, p = 0, plen = 0, eaten = 0;

    if (base == 0)
        return -1;
    if (len == 0) {
        *count = 0;
        *payload = 0;
        return 0;
    }
    buf = base + off;
    /*@ assert rebase: \valid_read(buf + (0 .. len - 1)); */

    /*@
    loop invariant bound:  remain <= len;
    loop invariant window: remain > 0 ==> \valid_read(buf + (0 .. remain - 1));
    loop invariant counts: n <= len && p <= len;
    loop invariant total:  n + p + remain == len;
    loop invariant start:  n == 0 ==> buf == base + off;
    loop invariant single: (len >= 2 && 1 <= base[off] && base[off] + 1 == len) ==>
        (n == 0 && remain == len && p == 0)
        || (n == 1 && remain == 0 && p == base[off]);
    loop assigns buf, remain, n, p, plen, eaten;
    loop variant remain;
  */
    while (remain > 0) {
        if (lv_next(buf, remain, &plen, &eaten) != 0)
            return -1;
        buf += eaten; /* advance, shrink, count: progress makes each safe */
        remain -= eaten;
        n++;
        p += plen;
    }
    *count = n;
    *payload = p;
    return 0;
}

/*
 * Harness. It gives Eva an entry point, which `check` needs before it can
 * close the RTE guards in lv_next and lv_scan, and it runs the inputs a parser
 * is judged on: valid, rebased, empty, NULL, a zero length, a truncated
 * record. The result is 0 when every call answers as the format says.
 *
 * main has no `ensures`, so nothing here proves that it returns 0. The WP goals
 * on main are only its RTE guards and the preconditions of its calls. Its
 * result is established by running it: `frama-c -eva -main main
 * -eva-precision 1` interprets it and reports bad == 0 (the default precision
 * merges states and reports bad in {0..3}).
 * That is the only evidence for the multi-record totals (2 records, 3 bytes),
 * for the rebased window, and for the -1 results of lv_scan on zero and
 * truncated records; lv_scan's contract does not state them.
 *
 * The checks are summed and branch-free on purpose. An `if (wrong) bad = 1;`
 * is dead code when the parser is right, and a smoke test reports dead code.
 */
/*@ assigns \nothing; */
int main(void)
{
    static const u8 good[5] = {2, 'a', 'b', 1, 'c'};
    static const u8 zero[3] = {1, 'x', 0};
    static const u8 cut[3] = {1, 'x', 5};
    u32 n = 0, p = 0;
    int r, bad = 0;

    r = lv_scan(good, 0, 5, &n, &p);
    bad += (r != 0) + (n != 2) + (p != 3);
    r = lv_scan(good, 3, 2, &n, &p); /* rebased: the record at offset 3 */
    bad += (r != 0) + (n != 1) + (p != 1);
    r = lv_scan(good, 5, 0, &n,
                &p); /* empty window: zero records, not an error */
    bad += (r != 0) + (n != 0) + (p != 0);
    r = lv_scan(0, 0, 0, &n,
                &p); /* NULL is refused even when the window is empty */
    bad += (r != -1);
    r = lv_scan(zero, 0, 3, &n, &p); /* second record has length 0 */
    bad += (r != -1);
    r = lv_scan(cut, 0, 3, &n, &p); /* second record claims 5 bytes, has 0 */
    bad += (r != -1);
    return bad;
}
