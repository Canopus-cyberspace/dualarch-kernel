/* 指定链接产物的目标架构，确保链接器生成与启动汇编匹配的机器码。 */
OUTPUT_ARCH(loongarch64)
/* 声明内核入口符号，固件或加载器跳转后会从这个符号开始执行。 */
ENTRY(_start)

/* 开始定义内核镜像的内存布局，后面的段顺序会直接影响运行地址。 */
SECTIONS
{
  . = 0x90000000;
  __kernel_start = .;

  /* 布置 代码段，把同类输入节收拢到连续地址范围，方便启动代码定位边界。 */
  .text : ALIGN(4K) {
    __text_start = .;
    *(.text.entry)
    *(.text .text.*)
    __text_end = .;
  }

  /* 布置 只读数据段，把同类输入节收拢到连续地址范围，方便启动代码定位边界。 */
  .rodata : ALIGN(4K) {
    __rodata_start = .;
    *(.rodata .rodata.*)
    __rodata_end = .;
  }

  /* 布置 已初始化数据段，把同类输入节收拢到连续地址范围，方便启动代码定位边界。 */
  .data : ALIGN(4K) {
    __data_start = .;
    *(.sdata .sdata.*)
    *(.data .data.*)
    __data_end = .;
  }

  /* 布置 零初始化数据段，把同类输入节收拢到连续地址范围，方便启动代码定位边界。 */
  .bss : ALIGN(4K) {
    __bss_start = .;
    *(.sbss .sbss.*)
    *(.bss .bss.*)
    *(COMMON)
    __bss_end = .;
  }

  __kernel_end = .;

  /DISCARD/ : {
    *(.eh_frame)
    *(.comment)
  }
}
