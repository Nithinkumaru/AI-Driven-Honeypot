# How the system decides: genuine user or hacker?

The system cannot know who a person is. It judges **what they do**, gives a score from
0 to 1, and treats **0.80 or more as a hacker**.

## The algorithm

```
Algorithm: IDENTIFY-VISITOR
Input : one request from a visitor (login, sign-up or search)
Output: GENUINE or HACKER

1. IF the visitor opens a trap address (/.env, /phpmyadmin, ...)   THEN HACKER
2. IF the invisible form box is filled                             THEN HACKER
3. Collect 14 clues about this request and the visitor's last few minutes
4. R <- highest score among the rules that match (0 if none match)
5. N <- probability of "attacker" from the GAN discriminator
        (login and sign-up only; N = 0 for searches)
6. Score <- maximum of R and N
7. IF Score >= 0.80 THEN HACKER:  show the fake shop and record everything
8. ELSE GENUINE:                  continue to the real shop
        (a wrong password is remembered and counted next time)
```

## The 14 clues

| About | Clues |
|---|---|
| How often | tries in the last minute, wrong passwords in 10 minutes, different usernames in 10 minutes, page requests in a minute |
| How the form was used | seconds spent on the form, invisible box filled, form's security code missing |
| What was typed | length, share of unusual symbols, SQL patterns, script (XSS) patterns, command or file-path patterns |
| What is calling | a tool or script instead of a browser, normal browser details missing |

## The rules

| What the visitor does | Rule score |
|---|---|
| Fills the invisible box that people cannot see | 0.99 |
| Uses a bait username that only a thief of the fake data would know | 0.99 |
| Types SQL injection, such as `' OR '1'='1` | 0.97 |
| Types a script, such as `<script>` | 0.95 |
| Types a command or file-path trick, such as `../../etc/passwd` | 0.95 |
| Uses a hacking tool (sqlmap, nikto, hydra and others) | 0.95 |
| 8 wrong passwords within 10 minutes | 0.92 |
| 5 different usernames within 10 minutes | 0.90 |
| 10 login or sign-up tries within 1 minute | 0.90 |
| The same wrong details from 3 different browser sessions within an hour | 0.85 |

## The GAN discriminator

A small neural network: **14 clues in, 64 neurons, 32 neurons, 3 outputs** (genuine,
attacker, generated). In training, a generator invents visitors, and the discriminator
learns to tell genuine, attacker and invented ones apart. The live site uses only the
discriminator: `N = e^attacker / (e^attacker + e^genuine)`.

It looks at all the clues together, so it can catch behaviour that no single rule names.

## Examples, run through the real detector

| Visitor | Rules (R) | Network (N) | Result |
|---|---|---|---|
| Normal customer | 0.00 | 0.02 | Genuine |
| Customer who mistypes the password 3 times | 0.00 | 0.03 | Genuine |
| SQL injection on the login page | 0.97 | 1.00 | Hacker |
| Bot that fills the invisible box | 0.99 | 1.00 | Hacker |
| A script trying a single login | 0.00 | 1.00 | Hacker (only the network caught it) |
| A person guessing passwords by hand | 0.92 | 0.09 | Hacker at the 9th try (only the rules caught it) |
| Trying many different usernames | 0.90 | 0.98 | Hacker at the 5th username |

The two rows marked "only" show why both parts are needed.

## Where it can be wrong

- A real customer who gets the password wrong 8 times in 10 minutes is treated as a hacker.
- Someone who guesses slowly, on one username, looks like a normal person.
- A thief who already has the correct password, and logs in calmly, looks genuine.
- Tries are counted per IP address and browser, so changing either one starts the count again.
- The network learned from made-up visitors, not from real attackers.

## Where it is in the code

| Part | File |
|---|---|
| The clues and the rules | `features.py` (`extract_features`, `rule_score`) |
| Memory of recent actions | `honeypot_system_hf_merged.py` (`BehaviourTracker`) |
| The final decision | `honeypot_system_hf_merged.py` (`HoneypotDiscriminator.analyze_user_input`) |
| Moving a hacker to the fake shop | `app.py` (`trap`) |

To see it working: **Admin > Attack dashboard**, then click any entry to see its score
and the reasons.
