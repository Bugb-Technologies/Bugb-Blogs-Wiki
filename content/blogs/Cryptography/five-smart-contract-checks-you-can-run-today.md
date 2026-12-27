---
title: "Five smart contract checks you can run today"
slug: "five-smart-contract-checks-you-can-run-today"
date: "2026-12-27"
author: "Bugb Security Team"
authorTitle: "Security Researchers"
excerpt: "One small Solidity contract with five real mistakes, five short tests that fail against it, and the fixed version that passes. Copy them, run them on your own machine and ask the same questions of your code."
category: "cryptography-privacy"
---
You can ask five useful questions of a smart contract in an afternoon. Is a permission left behind? Is the price old? Can a signed voucher be cashed twice? Is the zero address ever accepted as a real person? Do the balances still add up to the total? Below is one small contract that gets all five wrong, a test for each that fails, and the fixed contract that passes the same five. It runs on a throwaway chain inside your test process, so no money and no network node is involved.

![Five numbered questions about a till contract above a terminal that shows zero of five tests passing on the first version and five of five on the fixed one](https://www.bugb.io/images/blog/five-smart-contract-checks-you-can-run-today-five.png "Five questions, five tests, one contract.")

## Set it up

You need Node 22. In an empty folder:

```bash
npm init -y
npm i hardhat@2.26 ethers@6 solc@0.8.28
```

Add four files. `hardhat.config.js` is one line.

```js
module.exports={solidity:"0.8.28",networks:{hardhat:{hardfork:"cancun"}}};
```

`parts.sol` holds stand-ins for the outside world: a token, a price feed and a swap router that pulls only what it is told to.

```solidity
// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
// stand-ins for the outside world
contract Token {
  mapping(address=>uint) public balanceOf; mapping(address=>mapping(address=>uint)) public allowance;
  function mint(address to,uint a) external { balanceOf[to]+=a; }
  function approve(address s,uint a) external { allowance[msg.sender][s]=a; }
  function transfer(address t,uint a) external { balanceOf[msg.sender]-=a; balanceOf[t]+=a; }
  function transferFrom(address f,address t,uint a) external { allowance[f][msg.sender]-=a; balanceOf[f]-=a; balanceOf[t]+=a; }
}
contract Feed {
  uint public price=2e18; uint public updatedAt=block.timestamp;
}
contract Router { // an outside swap service: it pulls only what it is told to
  function fill(Token t,uint pull) external { t.transferFrom(msg.sender,address(this),pull); }
}
```

`load.js` compiles a contract and deploys it on the in-process chain.

```js
// compile one contract file with solc-js, deploy on Hardhat's in-process chain
const fs=require('fs'),solc=require('solc'),hre=require('hardhat'),{ethers}=require('ethers');
module.exports=async file=>{
  const out=JSON.parse(solc.compile(JSON.stringify({language:'Solidity',
    sources:{[file]:{content:fs.readFileSync(file,'utf8')}},
    settings:{evmVersion:'cancun',outputSelection:{'*':{'*':['abi','evm.bytecode.object']}}}}),
    {import:p=>({contents:fs.readFileSync(p,'utf8')})}));
  for(const x of out.errors||[]) if(x.severity==='error') throw new Error(x.formattedMessage);
  const all=Object.assign({},...Object.values(out.contracts));
  const provider=new ethers.BrowserProvider(hre.network.provider,undefined,{cacheTimeout:-1});
  const signers=await Promise.all([0,1,2].map(i=>provider.getSigner(i)));
  const deploy=async(name,args=[])=>{const c=all[name];
    const x=await new ethers.ContractFactory(c.abi,c.evm.bytecode.object,signers[0]).deploy(...args);
    await x.waitForDeployment();return x;};
  return{deploy,signers,hre,ethers};
};
```

## The contract with five mistakes

Save this as `till.sol`. A customer deposits tokens, the back office hands out signed vouchers, and the owner can swap tokens through the router.

```solidity
// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import "./parts.sol";

contract Till {
  Token public token; Feed public feed; Router public router;
  address public owner=msg.sender; address public signer=msg.sender;
  mapping(address=>uint) public balance; uint public total;
  constructor(Token t,Feed f,Router r){token=t;feed=f;router=r;}

  function deposit(uint a) external { token.transferFrom(msg.sender,address(this),a); balance[msg.sender]+=a; total+=a; }

  // 1. lends the router permission to pull
  function swap(uint amount,uint pull) external { require(msg.sender==owner);
    token.approve(address(router),amount);
    router.fill(token,pull);
  }
  // 2. what your tokens are worth, in dollars
  function worth(address who) external view returns(uint){ return balance[who]*feed.price()/1e18; }

  // 3 and 4. the back office signs a voucher, the customer cashes it
  function retireSigner() external { require(msg.sender==owner); signer=address(0); }
  function claim(uint amount,uint nonce,uint8 v,bytes32 r,bytes32 s) external {
    bytes32 h=keccak256(abi.encode(address(this),block.chainid,msg.sender,amount,nonce));
    require(ecrecover(h,v,r,s)==signer,"bad voucher");
    token.transfer(msg.sender,amount);
  }
  // 5. move your balance to someone else
  function give(address to,uint a) external {
    uint mine=balance[msg.sender]; uint theirs=balance[to];
    require(mine>=a);
    balance[msg.sender]=mine-a; balance[to]=theirs+a;
  }
}
```

## The five tests

`test.js` is this setup followed by the five tests below, in order.

```js
const test=require('node:test'), assert=require('node:assert');
const load=require('./load');
const FILE=process.env.TILL||'till.sol';
const e=v=>BigInt(v)*10n**18n;

async function setup(){
  const {deploy,signers,ethers,hre}=await load(FILE);
  const [owner,ana,ben]=signers;
  const token=await deploy('Token'), feed=await deploy('Feed'), router=await deploy('Router');
  const till=await deploy('Till',[token.target,feed.target,router.target]);
  const put=async(who,a)=>{const me=await who.getAddress();
    await (await token.mint(me,e(a))).wait();
    await (await token.connect(who).approve(till.target,e(a))).wait();
    await (await till.connect(who).deposit(e(a))).wait();};
  // a voucher signed by the back office, which here is the owner
  const voucher=async(who,amount,nonce)=>{
    const h=ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(
      ['address','uint256','address','uint256','uint256'],
      [till.target,31337,await who.getAddress(),e(amount),nonce]));
    // a raw signature, without the usual message prefix
    const s=new ethers.SigningKey(KEY0).sign(h);
    return [e(amount),nonce,s.v,s.r,s.s];};
  return {till,token,owner,ana,ben,put,voucher,hre,ethers};
}
// the first well known key of the local test chain. Never use it anywhere real.
const KEY0='0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const wait=async p=>(await p).wait();
```

### 1. The approval that stays

An approval is permission for another contract to pull your tokens. The test swaps through a router that takes nothing, then asks what the router may still take.

```js
test('1 no permission is left behind after a swap', async()=>{
  const t=await setup(); await t.put(t.ana,100);
  await wait(t.till.swap(e(40),0));           // the router takes nothing this time
  const left=await t.token.allowance(t.till.target,await t.till.router());
  assert.equal(left,0n,`router may still take ${left/e(1)} tokens`);
});
```

```text
AssertionError: router may still take 40 tokens
```

The fix is to take the permission back in the same transaction.

```diff
     router.fill(token,pull);
+    token.approve(address(router),0);
```

[Certora's account of the K3 sBOLD vault](https://www.bugb.io/resources/case-studies/k3-sbold-vault-approval-exploit) describes a router approval that was never reset, together with a swap check that looked at what came in and not at what left. Our fix handles the first half only. If your swaps move value, also compare the balance before and after and require that exactly the sold amount left.

### 2. The price from yesterday

A price feed gives you a number and the time it was written. Read both.

```js
test('2 a price that is a day old is refused', async()=>{
  const t=await setup(); await t.put(t.ana,100);
  await t.hre.network.provider.send('evm_increaseTime',[86400]);
  await t.hre.network.provider.send('evm_mine');
  await assert.rejects(t.till.worth(await t.ana.getAddress()),/price too old/);
});
```

The test moves the chain's clock forward one day and expects a refusal. Instead `worth` answered as if nothing had happened: `Missing expected rejection.`

```diff
-  function worth(address who) external view returns(uint){ return balance[who]*feed.price()/1e18; }
+  function worth(address who) external view returns(uint){
+    require(block.timestamp-feed.updatedAt()<=1 hours,"price too old");
+    return balance[who]*feed.price()/1e18;
+  }
```

One hour is our number. Pick yours from how often your feed really updates and how fast the asset moves, and decide who is told when it starts refusing. A price that is fresh can still be wrong, and a second stored copy of it can disagree with the live one, which is the shape of the [Hylo case](https://www.bugb.io/resources/case-studies/hylo-stale-price-exploit).

### 3. The voucher cashed twice

A signed voucher says "pay this address this much". Nothing in a signature says "once".

```js
test('3 a voucher works once', async()=>{
  const t=await setup(); await t.put(t.ben,100);
  const v=await t.voucher(t.ana,10,1);
  await wait(t.till.connect(t.ana).claim(...v));
  await assert.rejects(wait(t.till.connect(t.ana).claim(...v)),/already used/);
});
```

The second claim went through. The fix records the message as used before paying.

```diff
+    require(!used[h],"already used");
+    used[h]=true;
     token.transfer(msg.sender,amount);
```

Record the hash of the message, not the signature. The [Solidity documentation warns](https://github.com/ethereum/solidity/blob/develop/docs/units-and-global-variables.rst) that a valid signature can be turned into a different valid one without the private key. We tried it: we signed once, replaced the signature's second number with its mirror image (n minus s), flipped the one byte that goes with it, and asked the chain who signed. It named the same address both times. A contract that remembers signatures would have paid again.

The message also names the contract and the chain, so the same voucher cannot be replayed on a copy elsewhere. A one time value that was not cleared inside a single transaction is what SlowMist describes in the [zkLink Nova case](https://www.bugb.io/resources/case-studies/zklink-nova-reused-check).

### 4. Nobody signs as nobody

`ecrecover` tells you who signed. When the signature is nonsense it returns the zero address, as the same documentation page says: it returns zero on error. So if your signer is ever zero, nonsense matches.

```js
test('4 nobody can sign as the zero address', async()=>{
  const t=await setup(); await t.put(t.ben,100);
  await wait(t.till.retireSigner());          // "no more vouchers"
  const junk=[e(100),7,0,t.ethers.ZeroHash,t.ethers.ZeroHash];
  await assert.rejects(wait(t.till.connect(t.ana).claim(...junk)),/bad voucher/);
});
```

The owner set the signer to zero to say "no more vouchers". The test then sends a signature made of zeros and asks for 100 tokens. The first contract paid.

```diff
-    require(ecrecover(h,v,r,s)==signer,"bad voucher");
+    address who=ecrecover(h,v,r,s);
+    require(who!=address(0)&&who==signer,"bad voucher");
```

[OpenZeppelin's ECDSA library](https://github.com/OpenZeppelin/openzeppelin-contracts/blob/master/contracts/utils/cryptography/ECDSA.sol) handles both this and the flipped signature, and is the better choice than calling `ecrecover` yourself. The same family of mistake, reached through a bug in the chain's own software, appears in the [Hydration case](https://www.bugb.io/resources/case-studies/hydration-zero-address-oracle).

### 5. The sum that must match

The first four tests each check a thing we already suspect. This one checks a rule that must always be true, after 30 random moves. It does not need to know where the bug is.

```js
test('5 the balances always add up to the total', async()=>{
  const t=await setup(); const people=[t.ana,t.ben];
  await t.put(t.ana,100); await t.put(t.ben,100);
  const who=await Promise.all(people.map(p=>p.getAddress()));
  let seed=1; const pick=n=>(seed=(seed*48271)%2147483647)%n;
  for(let step=1;step<=30;step++){
    const from=pick(2), to=pick(2);           // sometimes the same person
    const amount=(await t.till.balance(who[from]))/2n;
    await wait(t.till.connect(people[from]).give(who[to],amount));
    const sum=(await t.till.balance(who[0]))+(await t.till.balance(who[1]));
    assert.equal(sum,await t.till.total(),
      `step ${step}: ${from===to?'gave to self':'transfer'}, sum ${sum/e(1)}, total ${(await t.till.total())/e(1)}`);
  }
});
```

```text
AssertionError: step 3: gave to self, sum 262, total 200
```

`give` reads both balances before writing either. When sender and receiver are the same person, the second write is built from the old copy and overwrites the first. Giving money to yourself creates money.

![Animation of Ana giving 50 tokens to Ana: both values are read first, the second write overwrites the first, and the balances add to 250 while the total says 200](https://www.bugb.io/images/blog/five-smart-contract-checks-you-can-run-today-self.gif "An example with round numbers. The test run hit the same thing at step 3.")

```diff
-    uint mine=balance[msg.sender]; uint theirs=balance[to];
-    require(mine>=a);
-    balance[msg.sender]=mine-a; balance[to]=theirs+a;
+    balance[msg.sender]-=a; balance[to]+=a;
```

Solidity 0.8 stops the subtraction if the balance is too small, so the `require` is no longer needed. A lending pool needs the same rule about sums. In the [EVAA case](https://www.bugb.io/resources/case-studies/evaa-ton-deposit-record-bug) the cause was different, a refused change that was not properly undone between two contracts, and the symptom was the same: the records stopped matching.

## Run it both ways

```bash
node --test --test-reporter=spec test.js
TILL=fixed.sol node --test --test-reporter=spec test.js
```

Copy `till.sol` to `fixed.sol` and apply the five changes above, adding `mapping(bytes32=>bool) public used;` for the third. Ours ends like this, first run and second:

```text
ℹ pass 0
ℹ fail 5

ℹ pass 5
ℹ fail 0
```

## What this does not tell you

Five passing tests mean five questions answered for one small contract. They say nothing about who may call your functions, about a call that comes back into your contract before you finish, about upgrade keys, or about the server that signs your vouchers. The random test walks one short path with a fixed seed, so a bug that needs a longer or stranger sequence stays hidden. Run it with more steps and more seeds. An audit by people is still worth having before real money arrives.

Your ten minutes: pick the one question of the five that would cost you most, and write that test against your own contract today. Then look at the parts around the contract, because the voucher signer in our example is a server too: [how to threat model a wallet or exchange in an hour](https://www.bugb.io/blogs/threat-model-a-wallet-or-exchange-in-an-hour).
