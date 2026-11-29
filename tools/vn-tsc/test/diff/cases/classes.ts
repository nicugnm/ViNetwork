// SPDX-License-Identifier: MIT OR Apache-2.0
// Classes, inheritance, accessors, statics, instanceof, errors and exceptions.

abstract class Shape {
    static count = 0;
    readonly name: string;
    constructor(name: string) {
        this.name = name;
        Shape.count++;
    }
    abstract area(): number;
    describe(): string {
        return `${this.name} area=${this.area().toFixed(2)}`;
    }
    toString(): string {
        return `Shape(${this.name})`;
    }
}
class Rect extends Shape {
    constructor(private readonly w: number, private readonly h: number) {
        super("rect");
    }
    area(): number {
        return this.w * this.h;
    }
}
class Square extends Rect {
    constructor(side: number) {
        super(side, side);
    }
    override describe(): string {
        return "square: " + super.describe();
    }
}
class Circle extends Shape {
    private r: number;
    constructor(r: number) {
        super("circle");
        this.r = r;
    }
    get radius(): number {
        return this.r;
    }
    set radius(v: number) {
        this.r = v < 0 ? 0 : v;
    }
    area(): number {
        return Math.PI * this.r * this.r;
    }
}
const shapes: Shape[] = [new Rect(2, 3), new Square(4), new Circle(1)];
for (const s of shapes) out(s.describe());
out(`count=${Shape.count} ${shapes[1] instanceof Rect} ${shapes[1] instanceof Square} ${shapes[0] instanceof Square} ${shapes[2] instanceof Shape}`);
const c = shapes[2] as Circle;
c.radius = -5;
out(`r=${c.radius} ${String(shapes[0])} ${`${shapes[1]}`}`);

// errors
class AppError extends Error {
    constructor(message: string, readonly code: number) {
        super(message);
        this.name = "AppError";
    }
}
function risky(n: number): number {
    if (n < 0) throw new RangeError(`negative: ${n}`);
    if (n === 0) throw new AppError("zero", 42);
    if (n > 100) throw new TypeError("too big");
    return n * 2;
}
for (const n of [5, -1, 0, 1000]) {
    try {
        out(`ok ${risky(n)}`);
    } catch (e) {
        if (e instanceof AppError) out(`AppError ${e.message} ${e.code} ${e.name} ${e instanceof Error} ${String(e)}`);
        else if (e instanceof RangeError) out(`RangeError ${e.message} ${e.name} ${String(e)}`);
        else if (e instanceof Error) out(`Error ${e.name}: ${e.message} ${e instanceof TypeError}`);
    } finally {
        out(`finally ${n}`);
    }
}
const plain = new Error("plain");
out(`${plain.name} ${plain.message} ${String(plain)} ${plain.toString()} ${String(new Error())}|`);
function thrower(): never {
    throw "a string";
}
try {
    thrower();
} catch (e) {
    out(`caught ${typeof e} ${String(e)}`);
}
function nested(): string {
    try {
        try {
            throw new Error("inner");
        } finally {
            out("inner finally");
        }
    } catch (e) {
        return `outer caught ${(e as Error).message}`;
    }
}
out(nested());
function finallyOverrides(): string {
    try {
        return "try";
    } finally {
        out("finally runs before return");
    }
}
out(finallyOverrides());

// static blocks and methods, interfaces, generics
interface Counter { next(): number }
class Seq implements Counter {
    private static made = 0;
    static make(start: number): Seq {
        Seq.made++;
        return new Seq(start);
    }
    static get instances(): number {
        return Seq.made;
    }
    private constructor(private n: number) {}
    next(): number {
        return this.n++;
    }
}
const seq = Seq.make(10);
const seq2 = Seq.make(0);
out(`${seq.next()} ${seq.next()} ${seq2.next()} instances=${Seq.instances}`);
class Box<T> {
    constructor(readonly value: T) {}
    map<U>(f: (v: T) => U): Box<U> {
        return new Box(f(this.value));
    }
}
out(new Box(3).map(v => v * 2).map(v => `v${v}`).value);
const bound = seq.next.bind(seq);
out(`bound ${bound()} ${bound()}`);
