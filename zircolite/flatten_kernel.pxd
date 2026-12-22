# C types for flatten_kernel.LiteralMatcher; the code itself is in flatten_kernel.py.
# setup.py compiles the two together. Every index stays bounds checked.
cimport cython


cdef class LiteralMatcher:
    cdef list words
    cdef list tiny
    cdef bint tiny_ascii
    cdef unsigned int shift
    cdef const unsigned char[::1] text
    cdef unsigned char[::1] near
    cdef int[::1] heads3
    cdef int[::1] heads4
    cdef int[::1] following
    cdef int[::1] run_end
    cdef int[::1] start
    cdef int[::1] length
    cdef long long[::1] found_in
    cdef long long search

    @cython.locals(common=cython.int[::1], filed=cython.int[::1], i=cython.Py_ssize_t, e=cython.Py_ssize_t,
                   size=cython.Py_ssize_t, start=cython.Py_ssize_t, first=cython.Py_ssize_t, seen=cython.int,
                   byte=cython.uint, roll=cython.uint, run=cython.uint, best_roll=cython.uint, best_run=cython.uint,
                   slot=cython.uint, mask=cython.uint, mix=cython.uint, uint32=cython.uint,
                   score=cython.longlong, lowest=cython.longlong)
    cdef int _file(self, Py_ssize_t count, list raws) except -1

    @cython.locals(found=list, raw=bytes, folded=bytes)
    cpdef list find(self, str value)

    @cython.locals(i=cython.Py_ssize_t, byte=cython.uint, roll=cython.uint, run=cython.uint, kinds=cython.uint,
                   entry=cython.int, shift=cython.uint, mask=cython.uint, mix=cython.uint, uint32=cython.uint)
    cdef int _scan(self, const unsigned char[::1] data, const unsigned char[::1] near, list found) except -1

    @cython.locals(e=cython.Py_ssize_t, begin=cython.Py_ssize_t, size=cython.Py_ssize_t, start=cython.Py_ssize_t,
                   k=cython.Py_ssize_t, byte=cython.uint)
    cdef int _compare(self, const unsigned char[::1] data, Py_ssize_t i, int entry, list found) except -1
