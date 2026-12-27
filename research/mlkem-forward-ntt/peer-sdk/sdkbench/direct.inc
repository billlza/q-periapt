fn batch_sender<'a>(rt: &'a Runtime, pk: &'a PublicKey)
    -> impl Fn(usize) -> q_periapt_sdk::Encapsulation + 'a
{
    move |n| {
        for _ in 1..n {
            drop(black_box(rt.encapsulate(pk, CTX).expect("direct")));
        }
        rt.encapsulate(pk, CTX).expect("direct")
    }
}
