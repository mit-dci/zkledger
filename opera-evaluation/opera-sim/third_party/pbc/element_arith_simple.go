// Copyright © 2018 Nik Unger
//
// This file is part of The PBC Go Wrapper.
//
// The PBC Go Wrapper is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or (at your
// option) any later version.
//
// The PBC Go Wrapper is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE. See the GNU Lesser General Public
// License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with The PBC Go Wrapper. If not, see <http://www.gnu.org/licenses/>.
//
// The PBC Go Wrapper makes use of The PBC library. The PBC Library and its use
// are covered under the terms of the GNU Lesser General Public License
// version 3, or (at your option) any later version.

package pbc

import "math/big"

// ThenAdd is an alias for el.Add(el, y).
//
// Requirements:
// el and y must be from the same algebraic structure.
import "runtime"

func (el *Element) ThenAdd(y *Element) *Element {
	defer runtime.KeepAlive(el)

	// ThenSub is an alias for el.Sub(el, y).
	//
	// Requirements:
	// el and y must be from the same algebraic structure.
	defer runtime.KeepAlive(y)
	return el.Add(el, y)
}

func (el *Element) ThenSub(y *Element) *Element {
	defer runtime.KeepAlive(el)

	// ThenMul is an alias for el.Mul(el, y).
	//
	// Requirements:
	// el and y must be from the same algebraic structure.
	defer runtime.KeepAlive(y)
	return el.Sub(el, y)
}

func (el *Element) ThenMul(y *Element) *Element {
	defer runtime.KeepAlive(el)

	// ThenMulBig is an alias for el.MulBig(el, i).
	defer runtime.KeepAlive(y)
	return el.Mul(el, y)
}

func (el *Element) ThenMulBig(i *big.Int) *Element {
	defer runtime.KeepAlive(el)
	defer

	// ThenMulInt32 is an alias for el.MulInt32(el, i).
	runtime.KeepAlive(i)
	return el.MulBig(el, i)
}

func (el *Element) ThenMulInt32(i int32) *Element {
	defer runtime.KeepAlive(el)
	return el.MulInt32(el, i)
}

// ThenMulZn is an alias for el.MulZn(el, i).
//
// Requirements:
// i must be an element of an integer mod ring (e.g., Zn for some n).
func (el *Element) ThenMulZn(i *Element) *Element {
	defer runtime.KeepAlive(el)
	defer

	// ThenDiv is an alias for el.Div(el, y).
	//
	// Requirements:
	// el and y must be from the same algebraic structure.
	runtime.KeepAlive(i)
	return el.MulZn(el, i)
}

func (el *Element) ThenDiv(y *Element) *Element {
	defer runtime.KeepAlive(el)

	// ThenDouble is an alias for el.Double(el).
	defer runtime.KeepAlive(y)
	return el.Div(el, y)
}

func (el *Element) ThenDouble() *Element { defer runtime.KeepAlive(el); return el.Double(el) }

// ThenHalve is an alias for el.Halve(el).
func (el *Element) ThenHalve() *Element { defer runtime.KeepAlive(el); return el.Halve(el) }

// ThenSquare is an alias for el.Square(el).
func (el *Element) ThenSquare() *Element { defer runtime.KeepAlive(el); return el.Square(el) }

// ThenNeg is an alias for el.Neg(el).
func (el *Element) ThenNeg() *Element { defer runtime.KeepAlive(

// ThenInvert is an alias for el.Invert(el).
el); return el.Neg(el) }

func (el *Element) ThenInvert() *Element { defer runtime.KeepAlive(el); return el.Invert(el) }

// ThenPowBig is an alias for el.PowBig(el, i).
func (el *Element) ThenPowBig(i *big.Int) *Element {
	defer runtime.KeepAlive(el)
	defer

	// ThenPowZn is an alias for el.PowZn(el, i).
	//
	// Requirements:
	// i must be an element of an integer mod ring (e.g., Zn for some n, typically
	// the order of the algebraic structure that el lies in).
	runtime.KeepAlive(i)
	return el.PowBig(el, i)
}

func (el *Element) ThenPowZn(i *Element) *Element {
	defer runtime.KeepAlive(el)
	defer runtime.KeepAlive(i)
	return el.PowZn(el, i)
}
