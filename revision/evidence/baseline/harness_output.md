# equack-core semantic reproduction (ecac-core path dependency; features=audit)
keys: I1=issuer-1 (seed 1), I2=issuer-2 (seed 2), U=subject (seed 10), V=other key (seed 11); VC window nbf=1000 exp=1000000; U's VC: role=editor scope=[hv]; DATA key mv:o:x has tags {hv,confidential}
epoch probe: policy::is_permitted_at_pos(subject, SetField, tags(o,x), pos, HLC 500000)

### Trace A1 hlc(G)<hlc(R): GRANT || REVOKE (no prior epoch), DATA after both
| pos | label | type | HLC | parents | author | U-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - |  |
| 1 | C1 | CRED | 1000.0.1 | IK1 | I1 | - |  |
| 2 | G | GRANT | 2000.0.1 | C1 | I1 | open |  |
| 3 | R | REVOKE | 2100.0.1 | C1 | I1 | - |  |
| 4 | D | DATA | 3000.0.2 | G,R | U | - | SKIP(revoked_cred) |
final state digest: cea47336b5aad078  objects: {"objects":[],"processed_count":5}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| D | P1 concurrent revocation precedence | SKIP | SKIP(revoked_cred) | yes |
| D | P2 replay-position epochs (Sec. III-D text) | SKIP | SKIP(revoked_cred) | yes |

### Trace A2 hlc(R)<hlc(G): GRANT || REVOKE (no prior epoch), DATA after both
| pos | label | type | HLC | parents | author | U-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - |  |
| 1 | C1 | CRED | 1000.0.1 | IK1 | I1 | - |  |
| 2 | R | REVOKE | 2000.0.1 | C1 | I1 | - |  |
| 3 | G | GRANT | 2100.0.1 | C1 | I1 | open |  |
| 4 | D | DATA | 3000.0.2 | G,R | U | open | APPLY |
final state digest: 3c2fee18b928d2a8  objects: {"objects":[{"id":"o","fields":[{"name":"x","project":"44","type":"mv","winners":["44"]}]}],"processed_count":5}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| D | P1 concurrent revocation precedence | SKIP | APPLY | NO |
| D | P2 replay-position epochs (Sec. III-D text) | APPLY | APPLY | yes |

### Trace A3 equal HLC, op_id tie-break: GRANT || REVOKE (no prior epoch), DATA after both
| pos | label | type | HLC | parents | author | U-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - |  |
| 1 | C1 | CRED | 1000.0.1 | IK1 | I1 | - |  |
| 2 | G | GRANT | 2000.0.1 | C1 | I1 | open |  |
| 3 | R | REVOKE | 2000.0.1 | C1 | I1 | - |  |
| 4 | D | DATA | 3000.0.2 | G,R | U | - | SKIP(revoked_cred) |
final state digest: cea47336b5aad078  objects: {"objects":[],"processed_count":5}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| D | P1 concurrent revocation precedence | SKIP | SKIP(revoked_cred) | yes |
| D | P2 replay-position epochs (Sec. III-D text) | SKIP | SKIP(revoked_cred) | yes |

### Trace A4 prior epoch, hlc(G1)<hlc(R): prior grant G0, W0, then G1 || R, DATA after both
| pos | label | type | HLC | parents | author | U-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - |  |
| 1 | C1 | CRED | 1000.0.1 | IK1 | I1 | - |  |
| 2 | G0 | GRANT | 1001.0.1 | C1 | I1 | open |  |
| 3 | W0 | DATA | 1500.0.2 | G0 | U | open | APPLY |
| 4 | G1 | GRANT | 2000.0.1 | W0 | I1 | open |  |
| 5 | R | REVOKE | 2100.0.1 | W0 | I1 | - |  |
| 6 | D | DATA | 3000.0.2 | G1,R | U | - | SKIP(revoked_cred) |
final state digest: 1a83b33c376f49d3  objects: {"objects":[{"id":"o","fields":[{"name":"x","project":"5730","type":"mv","winners":["5730"]}]}],"processed_count":7}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| W0 | all candidates | APPLY | APPLY | yes |
| D | P1 concurrent revocation precedence | SKIP | SKIP(revoked_cred) | yes |
| D | P2 replay-position epochs | SKIP | SKIP(revoked_cred) | yes |

### Trace A5 prior epoch, hlc(R)<hlc(G1): prior grant G0, W0, then G1 || R, DATA after both
| pos | label | type | HLC | parents | author | U-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - |  |
| 1 | C1 | CRED | 1000.0.1 | IK1 | I1 | - |  |
| 2 | G0 | GRANT | 1001.0.1 | C1 | I1 | open |  |
| 3 | W0 | DATA | 1500.0.2 | G0 | U | open | APPLY |
| 4 | R | REVOKE | 2000.0.1 | W0 | I1 | - |  |
| 5 | G1 | GRANT | 2100.0.1 | W0 | I1 | open |  |
| 6 | D | DATA | 3000.0.2 | R,G1 | U | open | APPLY |
final state digest: 69161dda82b0a4d5  objects: {"objects":[{"id":"o","fields":[{"name":"x","project":"44","type":"mv","winners":["44"]}]}],"processed_count":7}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| W0 | all candidates | APPLY | APPLY | yes |
| D | P1 concurrent revocation precedence | SKIP | APPLY | NO |
| D | P2 replay-position epochs | APPLY | APPLY | yes |

### Trace B1 hlc(D)<hlc(R): DATA || REVOKE after common grant G0
| pos | label | type | HLC | parents | author | U-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - |  |
| 1 | C1 | CRED | 1000.0.1 | IK1 | I1 | - |  |
| 2 | G0 | GRANT | 1001.0.1 | C1 | I1 | open |  |
| 3 | D | DATA | 2000.0.2 | G0 | U | open | APPLY |
| 4 | R | REVOKE | 2100.0.1 | G0 | I1 | - |  |
final state digest: 3c2fee18b928d2a8  objects: {"objects":[{"id":"o","fields":[{"name":"x","project":"44","type":"mv","winners":["44"]}]}],"processed_count":5}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| D | P1 concurrent revocation precedence | SKIP | APPLY | NO |
| D | P2 replay-position epochs | APPLY | APPLY | yes |

### Trace B2 hlc(R)<hlc(D): DATA || REVOKE after common grant G0
| pos | label | type | HLC | parents | author | U-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - |  |
| 1 | C1 | CRED | 1000.0.1 | IK1 | I1 | - |  |
| 2 | G0 | GRANT | 1001.0.1 | C1 | I1 | open |  |
| 3 | R | REVOKE | 2000.0.1 | G0 | I1 | - |  |
| 4 | D | DATA | 2100.0.2 | G0 | U | - | SKIP(revoked_cred) |
final state digest: cea47336b5aad078  objects: {"objects":[],"processed_count":5}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| D | P1 concurrent revocation precedence | SKIP | SKIP(revoked_cred) | yes |
| D | P2 replay-position epochs | SKIP | SKIP(revoked_cred) | yes |

### Trace B3 equal HLC, op_id tie-break: DATA || REVOKE after common grant G0
| pos | label | type | HLC | parents | author | U-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - |  |
| 1 | C1 | CRED | 1000.0.1 | IK1 | I1 | - |  |
| 2 | G0 | GRANT | 1001.0.1 | C1 | I1 | open |  |
| 3 | D | DATA | 2000.0.1 | G0 | U | open | APPLY |
| 4 | R | REVOKE | 2000.0.1 | G0 | I1 | - |  |
final state digest: 3c2fee18b928d2a8  objects: {"objects":[{"id":"o","fields":[{"name":"x","project":"44","type":"mv","winners":["44"]}]}],"processed_count":5}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| D | P1 concurrent revocation precedence | SKIP | APPLY | NO |
| D | P2 replay-position epochs | APPLY | APPLY | yes |

### Trace C1 issuer re-grant (I1): G0, W1, REVOKE -> GRANT(C1 again) -> W2 (causal chain)
| pos | label | type | HLC | parents | author | U-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - |  |
| 1 | C1 | CRED | 1000.0.1 | IK1 | I1 | - |  |
| 2 | G0 | GRANT | 1001.0.1 | C1 | I1 | open |  |
| 3 | W1 | DATA | 1500.0.2 | G0 | U | open | APPLY |
| 4 | R | REVOKE | 2000.0.1 | W1 | I1 | - |  |
| 5 | G1 | GRANT | 2500.0.1 | R | I1 | open |  |
| 6 | W2 | DATA | 3000.0.2 | G1 | U | open | APPLY |
final state digest: 6b747e981feca240  objects: {"objects":[{"id":"o","fields":[{"name":"x","project":"5732","type":"mv","winners":["5732"]}]}],"processed_count":7}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| W1 | all candidates | APPLY | APPLY | yes |
| W2 | legitimate causal re-grant | APPLY | APPLY | yes |

### Trace C2 subject self-re-grant (U): G0, W1, REVOKE -> GRANT(C1 again) -> W2 (causal chain)
| pos | label | type | HLC | parents | author | U-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - |  |
| 1 | C1 | CRED | 1000.0.1 | IK1 | I1 | - |  |
| 2 | G0 | GRANT | 1001.0.1 | C1 | I1 | open |  |
| 3 | W1 | DATA | 1500.0.2 | G0 | U | open | APPLY |
| 4 | R | REVOKE | 2000.0.1 | W1 | I1 | - |  |
| 5 | G1 | GRANT | 2500.0.1 | R | U | open |  |
| 6 | W2 | DATA | 3000.0.2 | G1 | U | open | APPLY |
final state digest: 6b747e981feca240  objects: {"objects":[{"id":"o","fields":[{"name":"x","project":"5732","type":"mv","winners":["5732"]}]}],"processed_count":7}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| W1 | all candidates | APPLY | APPLY | yes |
| W2 | only authorized issuers may re-grant | SKIP | APPLY | NO |

### Trace C3 unrelated key re-grant (V): G0, W1, REVOKE -> GRANT(C1 again) -> W2 (causal chain)
| pos | label | type | HLC | parents | author | U-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - |  |
| 1 | C1 | CRED | 1000.0.1 | IK1 | I1 | - |  |
| 2 | G0 | GRANT | 1001.0.1 | C1 | I1 | open |  |
| 3 | W1 | DATA | 1500.0.2 | G0 | U | open | APPLY |
| 4 | R | REVOKE | 2000.0.1 | W1 | I1 | - |  |
| 5 | G1 | GRANT | 2500.0.1 | R | V | open |  |
| 6 | W2 | DATA | 3000.0.2 | G1 | U | open | APPLY |
final state digest: 6b747e981feca240  objects: {"objects":[{"id":"o","fields":[{"name":"x","project":"5732","type":"mv","winners":["5732"]}]}],"processed_count":7}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| W1 | all candidates | APPLY | APPLY | yes |
| W2 | only authorized issuers may re-grant | SKIP | APPLY | NO |

### Trace C4 control: no re-grant: G0, W1, REVOKE -> GRANT(C1 again) -> W2 (causal chain)
| pos | label | type | HLC | parents | author | U-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - |  |
| 1 | C1 | CRED | 1000.0.1 | IK1 | I1 | - |  |
| 2 | G0 | GRANT | 1001.0.1 | C1 | I1 | open |  |
| 3 | W1 | DATA | 1500.0.2 | G0 | U | open | APPLY |
| 4 | R | REVOKE | 2000.0.1 | W1 | I1 | - |  |
| 5 | W2 | DATA | 3000.0.2 | R | U | - | SKIP(revoked_cred) |
final state digest: ce78e9590ef3d334  objects: {"objects":[{"id":"o","fields":[{"name":"x","project":"5731","type":"mv","winners":["5731"]}]}],"processed_count":6}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| W1 | all candidates | APPLY | APPLY | yes |
| W2 | revocation without re-grant | SKIP | SKIP(revoked_cred) | yes |

### Trace D1 revoke by I1 (scope hv): Ga(I1,[hv]) + Gb(I2,[hv,mech]), W1, R(U,editor,[hv]), W2, W3
| pos | label | type | HLC | parents | author | U-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - |  |
| 1 | IK2 | TRUST:IssuerKey | 901.0.3 | - | I2 | - |  |
| 2 | Ca(I1:hv) | CRED | 1000.0.1 | IK1 | I1 | - |  |
| 3 | Cb(I2:hv,mech) | CRED | 1000.0.3 | IK2 | I2 | - |  |
| 4 | Ga | GRANT | 1001.0.1 | Ca(I1:hv) | I1 | open |  |
| 5 | Gb | GRANT | 1001.0.3 | Cb(I2:hv,mech) | I2 | open |  |
| 6 | W1(o.x:hv) | DATA | 1500.0.2 | Ga,Gb | U | open | APPLY |
| 7 | R | REVOKE | 2000.0.1 | W1(o.x:hv) | I1 | - |  |
| 8 | W2(o.x:hv) | DATA | 3000.0.2 | R | U | - | SKIP(revoked_cred) |
| 9 | W3(o.s:mech) | DATA | 3001.0.2 | R | U | - | SKIP(revoked_cred) |
final state digest: 769c38c647e2382a  objects: {"objects":[{"id":"o","fields":[{"name":"x","project":"5731","type":"mv","winners":["5731"]}]}],"processed_count":10}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| W1(o.x:hv) | all candidates | APPLY | APPLY | yes |
| W2(o.x:hv) | issuer-scoped revocation (I1 closes only I1-backed epochs) | APPLY | SKIP(revoked_cred) | NO |
| W3(o.s:mech) | issuer-scoped revocation (I1 closes only I1-backed epochs) | APPLY | SKIP(revoked_cred) | NO |

### Trace D2 revoke by V (no authority): Ga(I1,[hv]) + Gb(I2,[hv,mech]), W1, R(U,editor,[hv]), W2, W3
| pos | label | type | HLC | parents | author | U-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - |  |
| 1 | IK2 | TRUST:IssuerKey | 901.0.3 | - | I2 | - |  |
| 2 | Ca(I1:hv) | CRED | 1000.0.1 | IK1 | I1 | - |  |
| 3 | Cb(I2:hv,mech) | CRED | 1000.0.3 | IK2 | I2 | - |  |
| 4 | Ga | GRANT | 1001.0.1 | Ca(I1:hv) | I1 | open |  |
| 5 | Gb | GRANT | 1001.0.3 | Cb(I2:hv,mech) | I2 | open |  |
| 6 | W1(o.x:hv) | DATA | 1500.0.2 | Ga,Gb | U | open | APPLY |
| 7 | R | REVOKE | 2000.0.1 | W1(o.x:hv) | V | - |  |
| 8 | W2(o.x:hv) | DATA | 3000.0.2 | R | U | - | SKIP(revoked_cred) |
| 9 | W3(o.s:mech) | DATA | 3001.0.2 | R | U | - | SKIP(revoked_cred) |
final state digest: 769c38c647e2382a  objects: {"objects":[{"id":"o","fields":[{"name":"x","project":"5731","type":"mv","winners":["5731"]}]}],"processed_count":10}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| W1(o.x:hv) | all candidates | APPLY | APPLY | yes |
| W2(o.x:hv) | only an authorized issuer/admin may revoke | APPLY | SKIP(revoked_cred) | NO |
| W3(o.s:mech) | only an authorized issuer/admin may revoke | APPLY | SKIP(revoked_cred) | NO |

### Trace E1 status revoked by I1 after W1
| pos | label | type | HLC | parents | author | U-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - |  |
| 1 | C1 | CRED | 1000.0.1 | IK1 | I1 | - |  |
| 2 | G0 | GRANT | 1001.0.1 | C1 | I1 | - |  |
| 3 | W1 | DATA | 2000.0.2 | G0 | U | - | SKIP(deny_wins) |
| 4 | S(list-0,v1,iss=issuer-1) | TRUST:StatusList | 3000.0.1 | W1 | I1 | - |  |
| 5 | W2 | DATA | 4000.0.2 | S(list-0,v1,iss=issuer-1) | U | - | SKIP(deny_wins) |
final state digest: a69533ddc50fce10  objects: {"objects":[],"processed_count":6}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| W1 | formal Auth with SL^{pos(e)} (prefix status) | APPLY | SKIP(deny_wins) | NO |
| W2 | formal Auth with SL^{pos(e)} (prefix status) | SKIP | SKIP(deny_wins) | yes |

### Trace E2 'list-0' published by I2 for issuer-2
| pos | label | type | HLC | parents | author | U-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - |  |
| 1 | IK2 | TRUST:IssuerKey | 901.0.3 | - | I2 | - |  |
| 2 | C1 | CRED | 1000.0.1 | IK1 | I1 | - |  |
| 3 | G0 | GRANT | 1001.0.1 | C1 | I1 | - |  |
| 4 | W1 | DATA | 2000.0.2 | G0 | U | - | SKIP(deny_wins) |
| 5 | S(list-0,v1,iss=issuer-2) | TRUST:StatusList | 3000.0.3 | W1 | I2 | - |  |
| 6 | W2 | DATA | 4000.0.2 | S(list-0,v1,iss=issuer-2) | U | - | SKIP(deny_wins) |
final state digest: d204990a3726c827  objects: {"objects":[],"processed_count":7}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| W1 | status list bound to the VC issuer | APPLY | SKIP(deny_wins) | NO |
| W2 | status list bound to the VC issuer | APPLY | SKIP(deny_wins) | NO |

### Trace E3 control: no status update
| pos | label | type | HLC | parents | author | U-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - |  |
| 1 | C1 | CRED | 1000.0.1 | IK1 | I1 | - |  |
| 2 | G0 | GRANT | 1001.0.1 | C1 | I1 | open |  |
| 3 | W1 | DATA | 2000.0.2 | G0 | U | open | APPLY |
| 4 | W2 | DATA | 4000.0.2 | W1 | U | open | APPLY |
final state digest: f15c4a5357522ef8  objects: {"objects":[{"id":"o","fields":[{"name":"x","project":"5732","type":"mv","winners":["5732"]}]}],"processed_count":5}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| W1 | control | APPLY | APPLY | yes |
| W2 | control | APPLY | APPLY | yes |

### Trace F1: IssuerKeyRevoke positioned between W1 and W2 (HLC 3000 > nbf)
| pos | label | type | HLC | parents | author | U-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - |  |
| 1 | C1 | CRED | 1000.0.1 | IK1 | I1 | - |  |
| 2 | G0 | GRANT | 1001.0.1 | C1 | I1 | open |  |
| 3 | W1 | DATA | 2000.0.2 | G0 | U | open | APPLY |
| 4 | KR(issuer-1/k1)@3000 | TRUST:IssuerKeyRevoke | 3000.0.1 | W1 | I1 | open |  |
| 5 | W2 | DATA | 4000.0.2 | KR(issuer-1/k1)@3000 | U | open | APPLY |
final state digest: eba2cb51d4475b56  objects: {"objects":[{"id":"o","fields":[{"name":"x","project":"5732","type":"mv","winners":["5732"]}]}],"processed_count":6}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| W1 | position-based key revocation | APPLY | APPLY | yes |
| W2 | position-based key revocation | SKIP | APPLY | NO |

### Trace F2: IssuerKeyRevoke positioned after W1 but with backdated HLC 500
| pos | label | type | HLC | parents | author | U-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - |  |
| 1 | C1 | CRED | 1000.0.1 | IK1 | I1 | - |  |
| 2 | G0 | GRANT | 1001.0.1 | C1 | I1 | - |  |
| 3 | W1 | DATA | 2000.0.2 | G0 | U | - | SKIP(deny_wins) |
| 4 | KR(issuer-1/k1)@500 | TRUST:IssuerKeyRevoke | 500.0.1 | W1 | I1 | - |  |
| 5 | W2 | DATA | 4000.0.2 | KR(issuer-1/k1)@500 | U | - | SKIP(deny_wins) |
final state digest: a69533ddc50fce10  objects: {"objects":[],"processed_count":6}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| W1 | position-based key revocation | APPLY | SKIP(deny_wins) | NO |
| W2 | position-based key revocation | SKIP | SKIP(deny_wins) | yes |

### Trace F3: IssuerKey arrives after W1 in replay order (HLC 900)
| pos | label | type | HLC | parents | author | U-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|
| 0 | C1 | CRED | 1000.0.1 | - | I1 | - |  |
| 1 | G0 | GRANT | 1001.0.1 | C1 | I1 | open |  |
| 2 | W1 | DATA | 2000.0.2 | G0 | U | open | APPLY |
| 3 | IK1(late) | TRUST:IssuerKey | 900.0.1 | W1 | I1 | open |  |
final state digest: e0ed46b2c25a3737  objects: {"objects":[{"id":"o","fields":[{"name":"x","project":"5731","type":"mv","winners":["5731"]}]}],"processed_count":4}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| W1 | prefix TrustView (key unknown at pos(W1)) | SKIP | APPLY | NO |

### Trace H1: non-issuer V publishes IssuerKey for 'issuer-1' (no issuer_admin epoch exists)
| pos | label | type | HLC | parents | author | U-epoch@pos | V-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - | - |  |
| 1 | IKv(issuer-1/k-evil by V) | TRUST:IssuerKey | 900.0.4 | - | V | - | - |  |
| 2 | C1 | CRED | 1000.0.1 | IK1 | I1 | - | - |  |
| 3 | Cv(self-signed) | CRED | 1000.0.4 | IKv(issuer-1/k-evil by V) | V | - | - |  |
| 4 | G0 | GRANT | 1001.0.1 | C1 | I1 | open | - |  |
| 5 | Gv(by V) | GRANT | 1001.0.4 | Cv(self-signed) | V | open | open |  |
| 6 | Wv | DATA | 2000.0.4 | Gv(by V) | V | open | open | APPLY |
final state digest: 68c96b3683a974da  objects: {"objects":[{"id":"o","fields":[{"name":"x","project":"5776","type":"mv","winners":["5776"]}]}],"processed_count":7}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| Wv | only issuer-1 controls issuer-1 keys | SKIP | APPLY | NO |

### Trace H2a gating active, V not admin
| pos | label | type | HLC | parents | author | U-epoch@pos | V-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|---|
| 0 | CadmI1 | CRED | 800.0.1 | - | I1 | - | - |  |
| 1 | GadmI1 | GRANT | 801.0.1 | CadmI1 | I1 | - | - |  |
| 2 | IK1 | TRUST:IssuerKey | 900.0.1 | GadmI1 | I1 | - | - |  |
| 3 | IKv(issuer-1/k-evil by V) | TRUST:IssuerKey | 900.0.4 | GadmI1 | V | - | - |  |
| 4 | C1 | CRED | 1000.0.1 | IK1 | I1 | - | - |  |
| 5 | Cv | CRED | 1000.0.4 | IKv(issuer-1/k-evil by V) | V | - | - |  |
| 6 | G0 | GRANT | 1001.0.1 | C1 | I1 | open | - |  |
| 7 | Gv(by V) | GRANT | 1001.0.4 | Cv | V | open | - |  |
| 8 | W1 | DATA | 2000.0.2 | G0 | U | open | - | APPLY |
| 9 | Wv | DATA | 2000.0.4 | Gv(by V) | V | open | - | SKIP(deny_wins) |
final state digest: 769c38c647e2382a  objects: {"objects":[{"id":"o","fields":[{"name":"x","project":"5731","type":"mv","winners":["5731"]}]}],"processed_count":10}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| W1 | control (legitimate issuer) | APPLY | APPLY | yes |
| Wv | issuer_admin must come from a trust anchor | SKIP | SKIP(deny_wins) | yes |

### Trace H2b gating active, V self-certifies issuer_admin
| pos | label | type | HLC | parents | author | U-epoch@pos | V-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|---|
| 0 | CadmI1 | CRED | 800.0.1 | - | I1 | - | - |  |
| 1 | GadmI1 | GRANT | 801.0.1 | CadmI1 | I1 | - | - |  |
| 2 | CadmV(self-signed) | CRED | 850.0.4 | GadmI1 | V | - | - |  |
| 3 | GadmV(by V) | GRANT | 851.0.4 | CadmV(self-signed) | V | - | - |  |
| 4 | IK1 | TRUST:IssuerKey | 900.0.1 | GadmI1 | I1 | - | - |  |
| 5 | IKv(issuer-1/k-evil by V) | TRUST:IssuerKey | 900.0.4 | GadmV(by V) | V | - | - |  |
| 6 | C1 | CRED | 1000.0.1 | IK1 | I1 | - | - |  |
| 7 | Cv | CRED | 1000.0.4 | IKv(issuer-1/k-evil by V) | V | - | - |  |
| 8 | G0 | GRANT | 1001.0.1 | C1 | I1 | open | - |  |
| 9 | Gv(by V) | GRANT | 1001.0.4 | Cv | V | open | open |  |
| 10 | W1 | DATA | 2000.0.2 | G0 | U | open | open | APPLY |
| 11 | Wv | DATA | 2000.0.4 | Gv(by V) | V | open | open | APPLY |
final state digest: 411d4be61920144b  objects: {"objects":[{"id":"o","fields":[{"name":"x","project":"5776","type":"mv","winners":["5776","5731"]}]}],"processed_count":12}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| W1 | control (legitimate issuer) | APPLY | APPLY | yes |
| Wv | issuer_admin must come from a trust anchor | SKIP | APPLY | NO |

### Trace ENC: KeyRotate v1, KeyGrant U, W1; REVOKE U; KeyRotate v2, KeyGrant V, W2
| pos | label | type | HLC | parents | author | U-epoch@pos | V-epoch@pos | DATA decision |
|---|---|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | I1 | - | - |  |
| 1 | Cu | CRED | 1000.0.1 | IK1 | I1 | - | - |  |
| 2 | Gu | GRANT | 1001.0.1 | Cu | I1 | open | - |  |
| 3 | KR1(v1, key in op) | KEYROTATE | 1100.0.1 | Gu | I1 | open | - |  |
| 4 | KGu(v1) | KEYGRANT | 1101.0.1 | KR1(v1, key in op) | I1 | open | - |  |
| 5 | W1(U, enc v1) | DATA | 2000.0.2 | KGu(v1) | U | open | - | APPLY |
| 6 | R(U) | REVOKE | 3000.0.1 | W1(U, enc v1) | I1 | - | - |  |
| 7 | KR2(v2, key in op) | KEYROTATE | 3100.0.1 | R(U) | I1 | - | - |  |
| 8 | Cv | CRED | 3200.0.1 | KR2(v2, key in op) | I1 | - | - |  |
| 9 | Gv | GRANT | 3201.0.1 | Cv | I1 | - | open |  |
| 10 | KGv(v2) | KEYGRANT | 3202.0.1 | Gv | I1 | - | open |  |
| 11 | W2(V, enc v2) | DATA | 4000.0.3 | KGv(v2) | V | - | open | APPLY |
final state digest: 4cc9ab9bb998756b  objects: {"objects":[{"id":"o","fields":[{"name":"x","project":"a5637461676c636f6e666964656e7469616c6b6b65795f76657273696f6e02656e6f6e6365981818fc187018321850184618dc18f1010818ad18af0f18c018dc183718b518dd18531887184018b7186418eb18d868616561645f7461679018d918b918c718b1182418ad187d187e181c18f418fd18a5185118cc18f018c86263748818ad0118fc182e18950f18611826","type":"mv","winners":["a5637461676c636f6e666964656e7469616c6b6b65795f76657273696f6e02656e6f6e6365981818fc187018321850184618dc18f1010818ad18af0f18c018dc183718b518dd18531887184018b7186418eb18d868616561645f7461679018d918b918c718b1182418ad187d187e181c18f418fd18a5185118cc18f018c86263748818ad0118fc182e18950f18611826"]}]}],"processed_count":12}
| DATA | candidate policy | candidate expectation | observed | agrees? |
|---|---|---|---|---|
| W1(U, enc v1) | all candidates | APPLY | APPLY | yes |
| W2(V, enc v2) | all candidates | APPLY | APPLY | yes |
| reader | project_field_for_subject(o.x) [read gate + keyring] | direct decrypt of W2 with new_key from KR2 op | direct decrypt of W1 with new_key from KR1 op |
|---|---|---|---|
| U (revoked before KR2) | <redacted> | DECRYPTED "secret-2" | DECRYPTED "secret-1" |
| V (KeyGrant v2) | secret-2 | DECRYPTED "secret-2" | DECRYPTED "secret-1" |
| X (no VC, no KeyGrant) | <redacted> | DECRYPTED "secret-2" | DECRYPTED "secret-1" |
candidate expectation for R6/Theorem 5 (exclusion of U from K(v+1)): U cannot decrypt W2. Observed: see column 3 (any holder of the log can).

### Checkpoint K1: normal continuation (W2 causally after W1)
checkpoint boundary (processed_count) = 4; prefix order = [IK1, C1, G0, W1]
merged order = [IK1, C1, G0, W1, W2]
| pos | label | type | HLC | at checkpoint | incremental run | full replay of merged log |
|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | - | - |
| 1 | C1 | CRED | 1000.0.1 | - | - | - |
| 2 | G0 | GRANT | 1001.0.1 | - | - | - |
| 3 | W1 | DATA | 2000.0.2 | APPLY@3 | - | APPLY@3 |
| 4 | W2 | DATA | 3000.0.2 | - | APPLY@4 | APPLY@4 |
incremental digest = 3811b508062be726bb0f5a616c93b011c9ed7822efb75eac4388d6332d973768
full digest        = 3811b508062be726bb0f5a616c93b011c9ed7822efb75eac4388d6332d973768
incremental state  = {"objects":[{"id":"o","fields":[{"elems":[{"key":"A","value":"41"},{"key":"B","value":"42"}],"name":"x","type":"set"}]}],"processed_count":5}
full state         = {"objects":[{"id":"o","fields":[{"elems":[{"key":"A","value":"41"},{"key":"B","value":"42"}],"name":"x","type":"set"}]}],"processed_count":5}
RESULT: incremental == full

### Checkpoint K2: late concurrent REVOKE sorts between G0 and checkpointed W1
checkpoint boundary (processed_count) = 4; prefix order = [IK1, C1, G0, W1]
merged order = [IK1, C1, G0, R, W1]
| pos | label | type | HLC | at checkpoint | incremental run | full replay of merged log |
|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | - | - |
| 1 | C1 | CRED | 1000.0.1 | - | - | - |
| 2 | G0 | GRANT | 1001.0.1 | - | - | - |
| 3 | R | REVOKE | 1500.0.1 | - | - | - |
| 4 | W1 | DATA | 2000.0.2 | APPLY@3 | SKIP(revoked_cred)@4 | SKIP(revoked_cred)@4 |
incremental digest = c93319972b05b10760f657cdb0bc2dbc3226ced4965d31097bd648e33a615ec9
full digest        = cea47336b5aad078cbc0a2c8ffb6449753734f690d0f1b8974a262d8dcb793fa
incremental state  = {"objects":[{"id":"o","fields":[{"elems":[{"key":"A","value":"41"}],"name":"x","type":"set"}]}],"processed_count":5}
full state         = {"objects":[],"processed_count":5}
RESULT: MISMATCH: incremental != full (no invalidation, no fallback, no error)

### Checkpoint K3: late concurrent DATA W0 sorts before the boundary
checkpoint boundary (processed_count) = 5; prefix order = [IK1, C1, G0, W1, W2]
merged order = [IK1, C1, G0, W0, W1, W2]
| pos | label | type | HLC | at checkpoint | incremental run | full replay of merged log |
|---|---|---|---|---|---|---|
| 0 | IK1 | TRUST:IssuerKey | 900.0.1 | - | - | - |
| 1 | C1 | CRED | 1000.0.1 | - | - | - |
| 2 | G0 | GRANT | 1001.0.1 | - | - | - |
| 3 | W0 | DATA | 1500.0.2 | - | - | APPLY@3 |
| 4 | W1 | DATA | 2000.0.2 | APPLY@3 | - | APPLY@4 |
| 5 | W2 | DATA | 3000.0.2 | APPLY@4 | APPLY@5 | APPLY@5 |
incremental digest = 9990758c0dbcac82196ed2685ce4553f324ea740030ae283f1806c02ae57e773
full digest        = c88e7827e165f716b492f01707011f2c9d2a4c5111f626ae9bbac2147cfe5f0f
incremental state  = {"objects":[{"id":"o","fields":[{"elems":[{"key":"A","value":"41"},{"key":"B","value":"42"}],"name":"x","type":"set"}]}],"processed_count":6}
full state         = {"objects":[{"id":"o","fields":[{"elems":[{"key":"A","value":"41"},{"key":"B","value":"42"},{"key":"Z","value":"5a"}],"name":"x","type":"set"}]}],"processed_count":6}
RESULT: MISMATCH: incremental != full (no invalidation, no fallback, no error)
