The test constructors require the `test-seal` feature. Shipped builds leave it disabled.

```compile_fail,E0599
let _forged = busbar_seal::KernelSeal::acquire_for_kernel();
```

```compile_fail,E0599
let _forged = busbar_seal::SlotSeal::acquire_for_tests();
```

The seals' fields are private. With `test-seal` disabled, the free mint functions are the only
public constructors.

```compile_fail,E0423
let _forged = busbar_seal::KernelSeal(());
```

```compile_fail,E0423
let _forged = busbar_seal::SlotSeal(());
```
