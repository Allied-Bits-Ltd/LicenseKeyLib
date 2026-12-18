# Identifier registry

The library treats product IDs, licence type IDs and feature bits as plain numbers. Their meaning is defined here, for
the products of Allied Bits Ltd. Other issuers who use the library keep their own registry; the numbers only have to
be unique among the keys one issuer signs and the products that trust that issuer's root.

## Products

| Product ID | Product |
|---|---|
| 1 | KeysGateway |
| 2 | KeyLord |

New products get the next free number. Numbers are never reused, even for discontinued products.

## Licence types

Licence type IDs are global across Allied Bits products, so that a number means the same edition everywhere it is
used. A product accepts the types it supports and refuses all others; the library does not judge the type.

| Type ID | Name |
|---|---|
| 1 | InternalServer |
| 2 | PublicServer |
| 3 | EndUserPro |

The licence terms of each product define what each type allows. New types get the next free number; numbers are never
reused.

## Feature bits

Each product defines its own feature bits (bit 0 to bit 63 of `LicenseData.Features`) in its own documentation.
Feature bits only grant: a set bit enables something, a cleared bit never restricts anything that would otherwise be
allowed, and a product ignores bits it does not know. Restrictions are never feature bits; they need a critical field
in the format ([format.md](format.md#13-compatibility-rules)).

## Signer EKU

The extended key usage OID that every Allied Bits licence signer certificate carries, and that every Allied Bits
product requires:

```
2.25.188026023633945711327794298033842712523
```

It is an OID under the `2.25` arc (ITU-T X.667: an OID made from a UUID), here from the UUID
`8d747eb3-57fd-45aa-bccd-e87b51186fcb` read as one 128-bit integer. **Other users of the library must use their own
OID**, for example one made the same way from a freshly generated UUID, or one under their own enterprise arc.
Sharing an EKU with another issuer would let that issuer's signers be accepted by your products if the roots were ever
shared.

To make one from a UUID, read its 32 hex digits as a single unsigned integer and write it in decimal after `2.25.`.

## Licence IDs

Licence IDs are assigned by the issuer, from 1 to 2⁶⁴−1, and must be unique among all keys the issuer signs.
Revocation, distrust allow-lists and logs refer to licences by this ID. The library keeps no record of issued IDs.

## Reserved numbers in the format

| Number | Reservation |
|---|---|
| Optional field numbers 1000–1023 | Private and test use; never assigned by the format. |
| Format version `FF` | Never assigned. |

See [format.md, section 10](format.md#10-reserved-values).
